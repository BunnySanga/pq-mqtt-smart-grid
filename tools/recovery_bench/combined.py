"""Cold-process and warm-link recovery through real MQTT and application ACKs."""
from contextlib import ExitStack
from collections import deque
import hashlib
import mmap
import multiprocessing as mp
import os
from pathlib import Path
import resource
from tempfile import TemporaryDirectory
from threading import Condition, Event, Lock
from time import perf_counter_ns, time
from traceback import extract_tb
import tracemalloc

from bench_recovery import CountingRelay
from conftest import make_policy, replace_class
from harness import Broker
from pqgrid.commands import CommandProcessor
from pqgrid.e2e.handshake import DeviceEndpoint
from pqgrid.fota.artifact import POLICY
from pqgrid.fota.publisher import part_payload_budget
from pqgrid.fota.station import Station
from pqgrid.mqtt import pki, tls, topics
from pqgrid.mqtt.broker import compile_acl
from pqgrid.mqtt.device_node import DeviceMqtt
from pqgrid.mqtt.utility_node import UtilityMqtt
from pqgrid.persistence.device import DeviceFlash, T_TICKET
from pqgrid.persistence.flash import FlashSim, record_size
from pqgrid.persistence.utility_db import open_utility
from pqgrid.policy import ResumeMode, decode_policy, encode_policy, validate
from pqgrid.registry import DeviceRecord
from pqgrid.suite.hkem import HybridKeyPair
from pqgrid.suite.rand import random_bytes
from pqgrid.suite.sig import mldsa_from_private_bytes, mldsa_keygen, mldsa_private_bytes, mldsa_public_bytes
from pqgrid.wire import peek_tag

from .e2e import DEVICE_CLASS, DID, flash_counts
from .evidence import collect
from .tls import GROUPS, ObservedCache
from .resources import Sampler

MODES = {"A": (False, False), "B": (True, False), "C": (False, True), "D": (True, True)}
RESTARTS = {"device": ("device",), "utility": ("utility",), "both": ("utility", "device")}
DETAIL_EVENTS = {"boot_start", "tcp_start", "tcp_connected", "tls_start", "serialized_ticket_at_cache",
                 "required_subscriptions_ready", "e2e_start", "establish_returned", "alert_enqueued", "alert_send_called"}


def body(attempt, purpose):
    return f"{attempt}:{purpose}".encode().ljust(64, b" ")


def label(payload):
    return hashlib.sha256(payload).hexdigest()[:16]


def resource_snapshot():
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return {"user_cpu_ns": round(usage.ru_utime * 1e9), "system_cpu_ns": round(usage.ru_stime * 1e9)}


def error_location(error):
    frame = extract_tb(error.__traceback__)[-1]
    return f"{type(error).__name__} at {Path(frame.filename).name}:{frame.lineno}"


class WorkerError(RuntimeError):
    """The worker provides only exception type and source location."""


def process_cpu(pid):
    path = Path(f"/proc/{pid}/stat")
    if not path.exists():
        return None
    fields = path.read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) * 1_000_000_000 // os.sysconf("SC_CLK_TCK")


def observe_utility_rotations(endpoint, mark):
    on_finished = endpoint.on_finished

    def observed_finished(topic_id, df):
        # A fresh NT returns after the credential and any bundled alerts have committed.
        result = on_finished(topic_id, df)
        if not result.replayed and peek_tag(result.final) == b"NT":
            mark("utility_rotation_durable")
        return result

    endpoint.on_finished = observed_finished


class Runtime:
    def __init__(self, role, cfg, scope):
        self.role = role
        self.minimal = cfg["observer"] == "minimal"
        self.events = deque(maxlen=2048)
        self.observer_drops = 0
        self.events_lock = Lock()
        self.ready = Event()
        self.boot_cpu = resource_snapshot()
        self.profile_spans = []
        if cfg["profile"]:
            serialize = tls._serialize

            def observed_serialize(session):
                stamp = perf_counter_ns()
                try:
                    return serialize(session)
                finally:
                    self.profile_spans.append(perf_counter_ns() - stamp)

            tls._serialize = observed_serialize
        self.mark("boot_start")
        policy = decode_policy(cfg["policy"])
        self.tls_enabled = cfg["tls"]
        self.port = cfg["ports"][role]
        cert = cfg["certs"][role]
        if role == "device":
            flash = FlashSim()
            image = scope.enter_context(open(cfg["image"], "r+b"))
            flash.mem = scope.enter_context(mmap.mmap(image.fileno(), 0))
            self.flash = flash
            self.df = DeviceFlash(flash, time)
            static = HybridKeyPair.from_private_bytes(cfg["device_key"])
            self.endpoint = DeviceEndpoint(DID, DEVICE_CLASS, policy, 1, static, flash=self.df)
            outbox = self.df.outbox(topics.alert(DEVICE_CLASS, DID), self.endpoint.profile.outbox_cap)
            commands = CommandProcessor(self.endpoint, lambda command: None, state=self.df.command_state())
            ctx = tls.device_context_from_policy(policy, cert.crt, cert.key)
            self.mq = DeviceMqtt(self.endpoint, commands, outbox, ctx, "localhost", self.port, reply_timeout=0.5)
            self.mq.tries = 3
            self.labels = {aid: label(payload) for _, aid, payload in outbox.queued()}
            self.settlements = {}
            self.settlement_ready = Condition()
            ack, add = outbox.ack, outbox.add

            def observed_add(aid, payload, kind):
                add(aid, payload, kind)
                self.labels[aid] = label(payload)
                self.mark("alert_enqueued", workload=self.labels[aid])

            def observed_ack(aid):
                workload = self.labels.pop(aid, None)
                if workload is not None:
                    self.mark("alert_ack_verified", workload=workload)
                ack(aid)
                if workload is not None:
                    with self.settlement_ready:
                        self.mark("outbox_ack_durable", workload=workload)
                        self.settlements[workload] = self.settlements.get(workload, 0) + 1
                        self.settlement_ready.notify_all()

            outbox.add, outbox.ack = observed_add, observed_ack
            publish = self.mq._publish

            def device_publish(topic, data):
                publish(topic, data)
                self.published(topic, data)

            self.mq._publish = device_publish
            write = self.df.save_ticket

            def save_credential(ticket):
                write(ticket)
                self.mark("device_credential_durable")

            self.df.save_ticket = save_credential
            on_final = self.endpoint.on_final

            def verify_final(message):
                result = on_final(message)
                self.mark("e2e_final_verified")
                return result

            self.endpoint.on_final = verify_final
        else:
            self.node = open_utility(cfg["db"], policy, HybridKeyPair.from_private_bytes(cfg["utility_key"]),
                                     mldsa_from_private_bytes(cfg["cmd_key"]), time, fence_path=cfg["fence"])
            scope.callback(self.node.db.close)
            self.endpoint = self.node.endpoint
            if self.endpoint.registry.get(DID) is None:
                key = HybridKeyPair.from_private_bytes(cfg["device_key"])
                self.endpoint.registry.add(DeviceRecord(DID, DEVICE_CLASS, key.pk))
            ctx = tls.utility_context(cfg["ca_files"], cert.crt, cert.key)
            self.mq = UtilityMqtt(self.node, ctx, "localhost", self.port)
            observe_utility_rotations(self.endpoint, self.mark)
            append, extend = self.mq.alerts.append, self.mq.alerts.extend

            def accepted(item):
                _, payload, duplicate = item
                self.mark("alert_accepted", workload=label(payload), duplicate=duplicate)

            def observed_append(item):
                append(item)
                accepted(item)

            def observed_extend(items):
                items = list(items)
                extend(items)
                for item in items:
                    accepted(item)

            self.mq.alerts.append, self.mq.alerts.extend = observed_append, observed_extend
            publish = self.mq._send

            def utility_publish(topic, data, retain=False):
                delivery = publish(topic, data, retain=retain)
                self.published(topic, data)
                return delivery

            self.mq._send = utility_publish

        self.cache = ObservedCache(ctx.cache, self.mark) if self.tls_enabled else None
        ctx.cache = self.cache
        self.observe_transport(ctx)
        self.mark("boot_complete")

    def mark(self, name, **details):
        if self.minimal and name in DETAIL_EVENTS:
            return
        with self.events_lock:
            if len(self.events) == self.events.maxlen:
                self.observer_drops += 1
            self.events.append({"role": self.role, "event": name, "time_ns": perf_counter_ns(), **details})

    def published(self, topic, data):
        if topic in (topics.hs_up(DID), topics.hs_down(DID)):
            tag = peek_tag(data).decode("ascii", errors="replace")
            self.mark("e2e_publish", message=tag if tag.isalpha() else "resync_hint",
                      payload_bytes=len(data), mqtt_bytes=topics.publish_size(topic, data))
        elif topic in (topics.alert(DEVICE_CLASS, DID), topics.control(DEVICE_CLASS, DID)):
            self.mark("application_publish", payload_bytes=len(data), mqtt_bytes=topics.publish_size(topic, data))

    def observe_transport(self, ctx):
        wrap = ctx.wrap_socket
        connack, suback = self.mq.c.on_connect, self.mq.c.on_subscribe

        def wrap_socket(*args, **kwargs):
            self.mark("tcp_connected")
            sock = wrap(*args, **kwargs)
            handshake = sock.do_handshake

            def observed_handshake():
                self.mark("tls_start")
                handshake()
                self.mark("tls_client_complete", reused=sock.session_reused, group=sock.get_group_name())

            sock.do_handshake = observed_handshake
            return sock

        def accepted(paho, userdata, flags, reason, props):
            if not reason.is_failure:
                self.mark("mqtt_connack")
                if self.role == "device" and flags.session_present:
                    self.mark("required_subscriptions_ready", retained=True)
                    self.ready.set()
            connack(paho, userdata, flags, reason, props)

        def subscribed(paho, userdata, mid, reasons, props):
            if suback is not None:
                suback(paho, userdata, mid, reasons, props)
            if reasons and all(not reason.is_failure for reason in reasons):
                self.mark("required_subscriptions_ready", retained=False)
                self.ready.set()

        ctx.wrap_socket, self.mq.c.on_connect, self.mq.c.on_subscribe = wrap_socket, accepted, subscribed

    def connect(self):
        self.ready.clear()
        if self.cache is not None:
            self.cache.saved.clear()
        self.mark("tcp_start")
        connect = self.mq.connect if self.role == "device" else self.mq.start
        connect(timeout=6)
        if not self.ready.wait(6):
            raise TimeoutError("subscriptions not ready")
        sock = self.mq.c.socket()
        if sock.get_group_name() not in GROUPS or sock.version() != "TLSv1.3":
            raise RuntimeError("unexpected TLS negotiation")
        return sock.session_reused

    def disconnect(self):
        if self.role == "device":
            self.mq.disconnect()
        else:
            self.mq.stop()

    def establish(self):
        self.mark("e2e_start")
        self.mq.establish()
        if not self.endpoint.confirmed:
            raise RuntimeError("E2E not confirmed")
        self.mark("establish_returned")

    def cache_ready(self):
        if self.cache is not None and not self.cache.saved.wait(6):
            raise TimeoutError("TLS cache write not observed")

    def send_alert(self, payload):
        self.mark("alert_send_called", workload=label(payload))
        self.mq.send_alert(b"benchmark", payload)

    def queue_alert(self, payload):
        self.mq.outbox.add(random_bytes(16), payload, b"benchmark")

    def wait_resync(self):
        if not self.mq.resync_requested.wait(6):
            raise TimeoutError("production resync hint not observed")
        self.mark("resync_observed")

    def wait_ack(self, workload):
        with self.settlement_ready:
            if not self.settlement_ready.wait_for(lambda: workload in self.settlements, timeout=6):
                raise TimeoutError("authenticated application settlement unavailable")

    def flush(self):
        if not self.mq.flush(3):
            raise TimeoutError("MQTT QoS acknowledgements not settled")

    def remove_cached_credentials(self, layer):
        if self.role != "device":
            raise ValueError("only the test device's retained state is in scope")
        if layer == "tls":
            self.cache.backend.clear()
        elif layer == "e2e":
            self.df.clear_ticket()
        else:
            raise ValueError("unknown credential layer")

    def snapshot(self, drain=False):
        if self.mq.internal_errors:
            raise RuntimeError("unexpected endpoint callback error")
        if self.role == "device":
            programmed, erases = flash_counts(self.flash)
            with self.df.store._lock:
                live = sum(record_size(len(key), len(raw)) for (_, key), (_, raw) in self.df.store._live.items())
                credential = len(self.df.store.get(T_TICKET) or b"")
            state = {"programmed": programmed, "erases": erases, "flash_live": live,
                     "flash_reserved": len(self.flash.mem), "credential_bytes": credential,
                     "flash_non_erased_bytes": len(self.flash.mem) - self.flash.mem[:].count(255)}
        else:
            state = {"fence": self.node.db._read_fence(), "db_bytes": Path(self.node.db.path).stat().st_size,
                     "wal_bytes": Path(self.node.db.path + "-wal").stat().st_size,
                     "fence_bytes": Path(self.node.db.fence_path).stat().st_size}
            (state["device_rows"], state["credential_bytes"]) = self.node.db.one(
                "SELECT count(*), coalesce(sum(length(record)), 0) FROM pasr_credentials")
        state["tls_cache_bytes"] = len(self.cache.backend.load() or b"") if self.cache is not None else 0
        if self.cache is not None:
            operations = list(self.cache.operations)
            for name in ("load", "clear", "save"):
                spans = [(wall, cpu) for operation, wall, cpu in operations if operation == name]
                state[f"cache_{name}_count"] = len(spans)
                state[f"cache_{name}_wall_ns"] = sum(wall for wall, _ in spans)
                state[f"cache_{name}_cpu_ns"] = sum(cpu for _, cpu in spans)
        if tracemalloc.is_tracing():
            state["python_current_bytes"], state["python_peak_bytes"] = tracemalloc.get_traced_memory()
        state["tls_serialize_calls"] = len(self.profile_spans)
        state["tls_serialize_wall_ns"] = sum(self.profile_spans)
        with self.events_lock:
            if self.observer_drops:
                raise RuntimeError("observer event buffer overflow")
            events = list(self.events)
            if drain:
                self.events.clear()
        if drain:
            if self.role == "utility":
                self.mq.alerts.drain()
            self.profile_spans.clear()
            if self.cache is not None:
                self.cache.operations.clear()
            if tracemalloc.is_tracing():
                tracemalloc.reset_peak()
        return {"role": self.role, "state": state, "events": events,
                "cpu": resource_snapshot(), "cpu_at_boot": self.boot_cpu}


def worker(role, config, pipe):
    with ExitStack() as scope:
        try:
            if config["resources"]:
                tracemalloc.start()
            runtime = Runtime(role, config, scope)
            scope.callback(runtime.disconnect)
            pipe.send((True, None))
            allowed = {"connect", "disconnect", "establish", "cache_ready", "send_alert", "queue_alert",
                       "wait_resync", "wait_ack", "snapshot", "flush", "remove_cached_credentials"}
            while True:
                name, args = pipe.recv()
                if name == "close":
                    break
                if name not in allowed:
                    raise ValueError("unexpected worker command")
                try:
                    pipe.send((True, getattr(runtime, name)(*args)))
                except Exception as exc:
                    pipe.send((False, error_location(exc)))
        except (EOFError, BrokenPipeError):
            pass
        except Exception as exc:
            pipe.send((False, error_location(exc)))
        finally:
            pipe.close()


class Worker:
    def __init__(self, role, config, sample_pid=None):
        context = mp.get_context("spawn")
        self.pipe, child = context.Pipe()
        self.process = context.Process(target=worker, args=(role, config, child))
        self.process.start()
        child.close()
        try:
            if sample_pid is not None:
                sample_pid(role, self.process.pid)
            self.result()
        except Exception:
            self.close()
            raise

    def result(self):
        if not self.pipe.poll(16):
            raise TimeoutError("worker deadline")
        success, result = self.pipe.recv()
        if not success:
            if result.startswith("TimeoutError at"):
                raise TimeoutError("endpoint operation deadline")
            raise WorkerError(result)
        return result

    def call(self, command, *args):
        self.pipe.send((command, args))
        return self.result()

    def close(self):
        if self.process.is_alive():
            try:
                self.pipe.send(("close", ()))
            except (OSError, BrokenPipeError):
                pass
            self.process.join(3)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(2)
        self.pipe.close()
        self.process.close()


class Fixture:
    def __init__(self, scope, tls_enabled, e2e_enabled, *, resources=False, profile=False, observer="standard",
                 enroll=True):
        root = Path(scope.enter_context(TemporaryDirectory()))
        broker = Broker(root / "broker")
        self.broker = broker
        self.sampler = Sampler() if resources else None
        if self.sampler is not None:
            self.sampler.watch("broker", broker.proc.pid)
            scope.callback(self.sampler.finish)
        scope.callback(broker.stop)
        device_key, utility_key = HybridKeyPair.generate(), HybridKeyPair.generate()
        command = mldsa_keygen()
        base = make_policy(utility_key.pk, mldsa_public_bytes(command), ca_set=(broker.ca_der(broker.ca),))
        mode = ResumeMode.PSK_KEM if e2e_enabled else ResumeMode.NONE
        policy = make_policy(base.utility_kem_pk, base.utility_cmd_pk, ca_set=base.ca_set,
                             classes=replace_class(base, DEVICE_CLASS, resume=mode))
        validate(policy)
        self.e2e_enabled = e2e_enabled
        profile = policy.profile(DEVICE_CLASS)
        image = root / "device.img"
        with image.open("xb") as output:
            output.write(bytes(FlashSim().mem))
        image.chmod(0o600)
        (root / "fence").mkdir()
        self.relays = {role: CountingRelay(broker.port) for role in ("device", "utility")}
        for relay in self.relays.values():
            scope.callback(relay.close)
        station = Station(str(root))
        raw_policy = encode_policy(policy)
        signed = station.build(POLICY, DEVICE_CLASS, policy.version, raw_policy, profile.fota_chunk_size,
                               part_payload_budget(profile.max_packet, DEVICE_CLASS, POLICY, policy.version))
        record = DeviceRecord(DID, DEVICE_CLASS, device_key.pk)
        broker.load_acl(compile_acl(signed.signed, raw_policy, station.anchors, [record], {}))
        device_cert = pki.device_cert(broker.ca, broker.dir + "/pki", DID)
        self.config = {"policy": raw_policy, "db": str(root / "utility.db"), "fence": str(root / "fence" / "authority"),
                       "image": str(image), "ports": {role: relay.port for role, relay in self.relays.items()},
                       "ca_files": [broker.trust_bundle], "certs": {"device": device_cert, "utility": broker.utility},
                       "device_key": device_key.private_bytes(), "utility_key": utility_key.private_bytes(),
                       "cmd_key": mldsa_private_bytes(command), "tls": tls_enabled,
                       "resources": resources, "profile": profile, "observer": observer}
        self.workers = {}
        scope.callback(self.close)
        if not enroll:
            return
        for role in ("utility", "device"):
            self.boot(role)
            if self.call(role, "connect"):
                raise RuntimeError("enrollment unexpectedly reused TLS")
            self.call(role, "cache_ready")
        self.call("device", "establish")
        for role in self.workers:
            self.call(role, "flush")

    def boot(self, role):
        self.workers[role] = Worker(role, self.config, self.sampler.watch if self.sampler is not None else None)

    def call(self, role, command, *args):
        return self.workers[role].call(command, *args)

    def close(self):
        for role in ("device", "utility"):
            if role in self.workers:
                self.workers.pop(role).close()

    def stream_totals(self):
        return {role: [sum(conn[i] for conn in relay.connections) for i in (0, 1)]
                for role, relay in self.relays.items()}

    def attempt(self, restart, workload_mode, ident, expected_tls, expected_e2e, missing=None):
        payload = body(ident, "primary")
        workload = label(payload)
        if workload_mode == "queued":
            self.call("device", "queue_alert", payload)
        if missing is not None:
            self.call("device", "remove_cached_credentials", missing)
        cold_roles = RESTARTS.get(restart, ())
        before = {role: self.call(role, "snapshot", True) for role in self.workers}
        trigger = perf_counter_ns()
        if restart == "warm":
            self.call("device", "disconnect")
        else:
            for role in reversed(cold_roles):
                self.workers.pop(role).close()
        traffic_before = self.stream_totals()
        broker_cpu = process_cpu(self.broker.proc.pid)
        start = perf_counter_ns()
        if self.sampler is not None:
            self.sampler.start()
        reused = {}
        for role in cold_roles:
            self.boot(role)
            reused[role] = self.call(role, "connect")
        if restart == "warm":
            reused["device"] = self.call("device", "connect")
        else:
            if restart == "utility":
                self.call("device", "send_alert", body(ident, "detect-utility-restart"))
                self.call("device", "wait_resync")
            self.call("device", "establish")
        if workload_mode != "queued":
            self.call("device", "send_alert", payload)
        self.call("device", "wait_ack", workload)
        for role in reused:
            self.call(role, "cache_ready")
        after = {role: self.call(role, "snapshot") for role in self.workers}
        broker_cpu_after = process_cpu(self.broker.proc.pid)
        traffic_after = self.stream_totals()
        events = [event for result in after.values() for event in result["events"] if event["time_ns"] >= start]
        accepted = [e for e in events if e["event"] == "alert_accepted" and e.get("workload") == workload]
        acks = [e for e in events if e.get("workload") == workload and e["event"] == "outbox_ack_durable"]
        if sum(not e["duplicate"] for e in accepted) != 1 or len(acks) != 1:
            raise RuntimeError("protected alert did not settle exactly once")
        commits = [e["time_ns"] for e in events if e["event"] in
                   {"cache_save_returned", "device_credential_durable", "utility_rotation_durable"}]
        handshake_events = [e for e in events if e["event"] == "e2e_publish" and e["message"] != "resync_hint"]
        tags = {e["message"] for e in handshake_events}
        actual_e2e = "full" if "CH" in tags else "resumed" if "RH" in tags else "reused-live"
        final_tag = "NT" if self.e2e_enabled else "FIN"
        if (actual_e2e == "resumed" and not {"RS", "DF", final_tag} <= tags
                or actual_e2e == "full" and not {"SH", "DF", final_tag} <= tags
                or restart == "warm" and tags):
            raise RuntimeError("missing or unexpected establishment flights")
        expected_mode = "reused-live" if restart == "warm" else "resumed" if expected_e2e else "full"
        if (not expected_tls and any(reused.values())) or (actual_e2e == "resumed" and expected_mode != actual_e2e):
            outcome = "failure"
        else:
            outcome = "success" if all(v == expected_tls for v in reused.values()) and actual_e2e == expected_mode else "fallback"
        ack_time = next(e["time_ns"] for e in events
                        if e["event"] == "alert_ack_verified" and e.get("workload") == workload)
        durability = max(acks[0]["time_ns"], *commits, start)
        metrics = {"alert_accept_ns": accepted[0]["time_ns"] - start, "alert_ack_verified_ns": ack_time - start,
                   "durable_recovery_ns": durability - start, "restart_inclusive_durable_ns": durability - trigger,
                   "intentional_stop_ns": start - trigger,
                   "new_tls_links": len(reused), "e2e_payload_bytes": sum(e["payload_bytes"] for e in handshake_events),
                   "handshake_publish_mqtt_bytes": sum(e["mqtt_bytes"] for e in handshake_events),
                   "duplicate_alert_deliveries": sum(e["duplicate"] for e in accepted)}
        metrics["protocol_ready_ns"] = next((e["time_ns"] - start for e in events
                                             if e["event"] == "e2e_final_verified"), None)
        for role in after:
            for key, value in after[role]["cpu"].items():
                baseline = after[role]["cpu_at_boot"] if role in cold_roles else before[role]["cpu"]
                metrics[f"{role}_{key}"] = value - baseline[key]
            for i, direction in enumerate(("to_broker", "from_broker")):
                metrics[f"{role}_{direction}_stream_bytes"] = traffic_after[role][i] - traffic_before[role][i]
        metrics["total_both_links_stream_bytes"] = sum(
            metrics[f"{role}_{direction}_stream_bytes"]
            for role in after for direction in ("to_broker", "from_broker"))
        if broker_cpu is not None and broker_cpu_after is not None:
            metrics["broker_cpu_ns"] = broker_cpu_after - broker_cpu
        for key in ("programmed", "erases"):
            metrics[f"device_{key}"] = after["device"]["state"][key] - (
                0 if "device" in cold_roles else before["device"]["state"][key])
        metrics["utility_fenced_transactions"] = after["utility"]["state"]["fence"] - before["utility"]["state"]["fence"]
        metrics["device_live_flash_bytes"] = after["device"]["state"]["flash_live"]
        metrics["device_credential_bytes"] = after["device"]["state"]["credential_bytes"]
        metrics["utility_db_bytes"] = after["utility"]["state"]["db_bytes"]
        for role, values in after.items():
            state = values["state"]
            for field in ("tls_cache_bytes", "flash_reserved", "flash_non_erased_bytes", "wal_bytes", "fence_bytes",
                          "device_rows", "credential_bytes", "python_current_bytes", "python_peak_bytes"):
                if field in state:
                    metrics[f"{role}_{field}"] = state[field]
            if self.config["profile"]:
                metrics[f"{role}_tls_serialize_calls"] = state["tls_serialize_calls"]
                metrics[f"{role}_tls_serialize_wall_ns"] = state["tls_serialize_wall_ns"]
        if self.sampler is not None:
            samples = self.sampler.finish()
            events.extend(samples)
            for role in ("device", "utility", "broker"):
                pid = self.broker.proc.pid if role == "broker" else self.workers[role].process.pid
                current = [e for e in samples if e["role"] == role and e["pid"] == pid]
                rss = [e["rss_bytes"] for e in current]
                metrics[f"{role}_rss_sampled_peak_bytes"] = max(rss) if rss else None
                metrics[f"{role}_rss_first_sample_bytes"] = rss[0] if rss else None
                metrics[f"{role}_rss_last_sample_bytes"] = rss[-1] if rss else None
                metrics[f"{role}_rss_samples"] = len(rss)
                if len(current) > 1:
                    metrics[f"{role}_rss_average_interval_ns"] = (current[-1]["time_ns"] - current[0]["time_ns"]) / (len(current) - 1)
        events.append({"role": "controller", "event": "observed_modes", "time_ns": perf_counter_ns(),
                       "tls_reused": reused, "e2e": actual_e2e, "missing_credential": missing})
        events.append({"role": "controller", "event": "recovery_trigger", "time_ns": trigger})
        events.sort(key=lambda event: event["time_ns"])
        return outcome, metrics, events


def run(args):
    cases = [f"{mode}/{restart}" for restart in RESTARTS for mode in MODES]
    if args.workload == "warm":
        cases = ["D/warm"]
    if args.layer == "failures":
        cases = ["missing-device-tls", "missing-device-e2e"]

    def attempt(case, block, ident):
        if args.layer == "failures":
            missing, mode, restart = case.rsplit("-", 1)[1], "D", "device"
        else:
            missing = None
            mode, restart = case.split("/")
        tls_enabled, e2e_enabled = MODES[mode]
        with ExitStack() as scope:
            fixture = Fixture(scope, tls_enabled, e2e_enabled, resources=args.layer == "resources",
                              profile=args.profile, observer=args.observer)
            return fixture.attempt(restart, args.workload, ident, tls_enabled and missing != "tls",
                                   e2e_enabled and missing != "e2e", missing=missing)

    return collect(args, cases, attempt)
