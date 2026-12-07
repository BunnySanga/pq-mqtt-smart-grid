"""Measurement-only wrappers. The archive in /candidate is never modified."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Condition
from time import perf_counter_ns, process_time_ns, thread_time_ns
from unittest.mock import patch
import hashlib
import multiprocessing as mp
import os
import traceback

from recovery_bench import combined
from pqgrid.commands import device as command_device, utility as command_utility
from pqgrid.policy import decode_policy

ROLES = ("utility", "device")
IDENTITIES = {"O1": (b"der-0001", "der_ctrl"), "O3": (b"meter-0001", "smart_meter")}


def rss(pid):
    return int(Path(f"/proc/{pid}/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")


class ObservedRuntime(combined.Runtime):
    def __init__(self, role, cfg, scope):
        self.signal = Condition()
        self.up = self.down = 0
        super().__init__(role, cfg, scope)
        self.policy_hash = decode_policy(cfg["policy"]).digest().hex()
        client = self.mq.c
        send, recv = client._sock_send, client._sock_recv

        def mqtt_send(data):
            count = send(data)
            self.up += count
            return count

        def mqtt_recv(size):
            data = recv(size)
            self.down += len(data)
            return data

        client._sock_send, client._sock_recv = mqtt_send, mqtt_recv
        publish, ack_callback, conn_callback = client.publish, client.on_publish, client.on_connect

        def publish_packet(topic, payload=None, *args, **kwargs):
            result = publish(topic, payload, *args, **kwargs)
            self.mark("mqtt_publish_handed_off", topic=topic, mid=result.mid, size=len(payload or b""))
            return result

        def broker_ack(client, userdata, mid, reason, props):
            self.mark("broker_puback", mid=mid, reason=reason.value)
            if ack_callback is not None:
                return ack_callback(client, userdata, mid, reason, props)

        def connack(client, userdata, flags, reason, props):
            self.session_present = bool(flags.session_present)
            return conn_callback(client, userdata, flags, reason, props)

        client.publish, client.on_publish, client.on_connect = publish_packet, broker_ack, connack
        if role == "utility":
            accept = self.node.db.accept_alerts

            @contextmanager
            def committed(did, alerts):
                with accept(did, alerts) as duplicates:
                    yield duplicates
                for (_, payload), duplicate in zip(alerts, duplicates, strict=True):
                    self.mark("sqlite_inbox_committed", workload=combined.label(payload), duplicate=duplicate)

            self.node.db.accept_alerts = committed
        if cfg["kind"] == "O1":
            self.observe_tiers(scope)

    def mark(self, name, **fields):
        super().mark(name, **fields)
        with self.signal:
            self.signal.notify_all()

    def observe_tiers(self, scope):
        if self.role == "utility":
            receive = self.mq.telemetry.append

            def telemetry(item):
                result = receive(item)
                self.mark("telemetry_received", workload=combined.label(item[1]))
                return result

            self.mq.telemetry.append = telemetry
            status = self.node.commands.on_status

            def verified_status(packet):
                result = status(packet)
                self.mark("command_status_verified", sequence=result[1], status=result[2].decode())
                return result

            self.node.commands.on_status = verified_status
            targets = [(command_utility, "mldsa_sign", "command_sign"),
                       (command_utility, "mldsa_verify", "issuer_reverify")]
        else:
            apply = self.mq.proc.actuate
            written = self.mq.proc.state.write_applied

            def applied(data):
                result = apply(data)
                self.mark("command_applied", workload=combined.label(data))
                return result

            def durable(sequence):
                result = written(sequence)
                self.mark("command_applied_durable", sequence=sequence)
                return result

            self.mq.proc.actuate, self.mq.proc.state.write_applied = applied, durable
            targets = [(command_device, "mldsa_verify", "command_verify")]
        for module, attr, event in targets:
            original = getattr(module, attr)

            def timed(*args, original=original, event=event):
                started, cpu = perf_counter_ns(), thread_time_ns()
                value = original(*args)
                cpu_ns, elapsed = thread_time_ns() - cpu, perf_counter_ns() - started
                sig = value if event == "command_sign" else args[1]
                self.mark(event, duration_ns=elapsed, thread_cpu_ns=cpu_ns, signature_bytes=len(sig),
                          valid=True if event == "command_sign" else value)
                return value

            scope.enter_context(patch.object(module, attr, timed))

    def send_tier(self, tier, payload):
        self.mark("operation_start", tier=tier, workload=combined.label(payload))
        if tier == "T1":
            self.mq.send_telemetry(payload)
        elif tier == "T2":
            self.send_alert(payload)
        elif tier == "T3":
            return self.mq.command(combined.DID, payload, 300)
        else:
            raise ValueError(tier)

    def await_event(self, name, fields):
        def present():
            with self.events_lock:
                return any(e["event"] == name and all(e.get(k) == v for k, v in fields.items()) for e in self.events)
        with self.signal:
            if not self.signal.wait_for(present, timeout=7):
                raise TimeoutError(f"{self.role} missing {name}")

    def snapshot(self, drain=False):
        result = super().snapshot(drain)
        sock = self.mq.c.socket()
        state = result["state"]
        state.update(mqtt_to_broker_bytes=self.up, mqtt_from_broker_bytes=self.down, rss_bytes=rss(os.getpid()),
                     policy_digest=self.policy_hash, required_ready=self.mq.connected.is_set(),
                     granted_filters=sorted(self.mq._subscriptions.granted), session_present=getattr(self,"session_present",None))
        if sock is not None:
            state.update(tls_reused=sock.session_reused, tls_version=sock.version(), tls_group=sock.get_group_name(),
                         tls_cipher=sock.cipher()[0])
        if self.role == "utility":
            session = self.endpoint.current_session(combined.DID)
            state["inbox_rows"], state["inbox_payload_bytes"] = self.node.db.one(
                "SELECT count(*),coalesce(sum(length(payload)),0) FROM alert_inbox")
            state["resumed_parent"] = bool(session and session.resume_parent)
        else:
            session = self.endpoint.session
            state["confirmed"] = self.endpoint.confirmed
            state["outbox_count"] = len(self.mq.outbox.queued())
        state["session_label"] = hashlib.sha256(session.sid).hexdigest()[:20] if session else None
        return result

    def meter(self, phase):
        started = process_time_ns()
        snap = self.snapshot(drain=phase == "before")
        snap["cpu_edge_ns"] = process_time_ns() if phase == "before" else started
        return snap


def worker(role, cfg, pipe):
    with ExitStack() as scope:
        try:
            combined.DID, combined.DEVICE_CLASS = IDENTITIES[cfg["kind"]]
            runtime = ObservedRuntime(role, cfg, scope)
            scope.callback(runtime.disconnect)
            pipe.send((True, None))
            allowed = {"connect", "disconnect", "establish", "cache_ready", "send_alert", "queue_alert",
                       "wait_resync", "wait_ack", "snapshot", "flush", "remove_cached_credentials",
                       "send_tier", "await_event", "meter"}
            while True:
                name, args = pipe.recv()
                if name == "close":
                    break
                if name not in allowed:
                    raise ValueError(name)
                pipe.send((True, getattr(runtime, name)(*args)))
        except (EOFError, BrokenPipeError):
            pass
        except Exception as e:
            pipe.send((False, f"{type(e).__name__}: {e} at {traceback.extract_tb(e.__traceback__)[-1].name}"))
        finally:
            pipe.close()


class MeasuredWorker(combined.Worker):
    def __init__(self, role, config):
        ctx = mp.get_context("spawn")
        self.pipe, child = ctx.Pipe()
        self.process = ctx.Process(target=worker, args=(role, config, child))
        self.process.start()
        child.close()
        try:
            self.result()
        except BaseException:
            self.close()
            raise


class Fixture(combined.Fixture):
    def __init__(self, scope, kind, tls_enabled=True, e2e_enabled=True, enroll=True):
        self.kind = kind
        self.snapshots = {"device": [], "utility": []}
        did, cls = IDENTITIES[kind]
        scope.enter_context(patch.multiple(combined, DID=did, DEVICE_CLASS=cls))
        super().__init__(scope, tls_enabled, e2e_enabled, enroll=enroll)

    def boot(self, role):
        self.workers[role] = MeasuredWorker(role, dict(self.config, kind=self.kind))

    def call(self, role, command, *args):
        if command == "snapshot" and not args and role == "utility":
            # The candidate already observed application settlement. Collect late publisher PUBACKs
            # before taking the end-of-window byte snapshots. Application event timestamps stay intact.
            for sender in ROLES:
                self.workers[sender].call("flush")
        value = super().call(role, command, *args)
        if command == "snapshot":
            self.snapshots[role].append(value)
        return value
