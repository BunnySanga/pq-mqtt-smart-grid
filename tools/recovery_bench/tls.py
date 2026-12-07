"""Separate full/resumed MQTT transport probes for each broker-facing role."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter_ns, thread_time_ns, time

from bench_recovery import CountingRelay
from harness import Broker, Plant
from pqgrid.mqtt.utility_node import UtilityMqtt
from pqgrid.persistence.utility_db import open_utility

from .evidence import collect

CASES = ("device-full", "device-resumed", "utility-full", "utility-resumed")
GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768"}


def observe_required_suback(node, on_ready):
    """Record the SUBACK that actually made this endpoint ready on this connection."""
    suback = node.c.on_subscribe

    def subscribed(*args):
        was_ready = node.connected.is_set()
        suback(*args)
        if not was_ready and node.connected.is_set():
            on_ready()

    node.c.on_subscribe = subscribed


class ObservedCache:
    def __init__(self, backend, record):
        self.backend = backend
        self.record = record
        self.saved = Event()
        self.operations = []
        self.first_write_end = None

    def load(self):
        return self._operation("load", self.backend.load)

    def clear(self):
        return self._operation("clear", self.backend.clear)

    def save(self, encoded):
        self.record("serialized_ticket_at_cache")
        self._operation("save", self.backend.save, encoded)
        self.record("cache_save_returned")
        if self.first_write_end is None:
            self.first_write_end = perf_counter_ns()
        self.saved.set()

    def _operation(self, name, operation, *args):
        start = perf_counter_ns()
        cpu = thread_time_ns()
        result = operation(*args)
        self.operations.append((name, perf_counter_ns() - start, thread_time_ns() - cpu))
        return result


class Fixture:
    def __init__(self, scope, role):
        self.role = role
        directory = Path(scope.enter_context(TemporaryDirectory()))
        self.broker = Broker(directory / "broker")
        scope.callback(self.broker.stop)
        self.relay = CountingRelay(self.broker.port)
        scope.callback(self.relay.close)
        self.broker.port = self.relay.port
        self.plant = Plant(self.broker, directory)
        scope.callback(self.plant.close)
        self.device = self.plant.add(b"meter-0001", "smart_meter") if role == "device" else None
        self.plant.publish_acl()
        self.connected_before = False

    def rebuild(self):
        if self.role == "device":
            if self.connected_before:
                self.plant.boot(self.device)
            mq = self.device.mq
            return mq, mq.connect, mq.disconnect
        p = self.plant
        if self.connected_before:
            p.node.db.close()
            p.node = open_utility(p.db_path, p.policy, p.u_static, p.cmd_sk, time)
            p.u = UtilityMqtt(p.node, self.broker.utility_ctx(), "localhost", self.relay.port)
        return p.u, p.u.start, p.u.stop

    def probe(self, resume):
        node, connect, disconnect = self.rebuild()
        client = node.c
        self.connected_before = True
        ctx = client._ssl_context
        if not resume:
            # Full probes begin without a credential and still observe ticket collection.
            ctx.cache.clear()
        if resume and not ctx.cache.load():
            raise RuntimeError("no valid TLS credential was retained after enrollment")
        connection_start = len(self.relay.connections)
        events, observations = [], {}
        ready = Event()

        def record(name):
            stamp = perf_counter_ns()
            traffic = tuple(self.relay.connections[connection_start]) if len(self.relay.connections) > connection_start else (0, 0)
            observations.setdefault(name, (stamp, *traffic))
            events.append({"role": self.role, "event": name, "time_ns": stamp,
                           "client_to_broker_bytes": traffic[0], "broker_to_client_bytes": traffic[1]})

        observed_cache = ObservedCache(ctx.cache, record)
        ctx.cache = observed_cache
        wrap = ctx.wrap_socket
        handler = client.on_connect
        handshake_cpu_ns = 0

        def wrap_socket(*args, **kwargs):
            record("tcp_connected")
            sock = wrap(*args, **kwargs)
            handshake = sock.do_handshake

            def observed_handshake():
                nonlocal handshake_cpu_ns
                record("tls_start")
                cpu = thread_time_ns()
                handshake()
                handshake_cpu_ns = thread_time_ns() - cpu
                record("tls_client_complete")

            sock.do_handshake = observed_handshake
            return sock

        def accepted(paho, userdata, flags, reason, properties):
            if not reason.is_failure:
                record("mqtt_connack_peer_accept_observed")
            return handler(paho, userdata, flags, reason, properties)

        def subscriptions_ready():
            record("successful_suback")
            ready.set()

        ctx.wrap_socket, client.on_connect = wrap_socket, accepted
        observe_required_suback(node, subscriptions_ready)
        record("tcp_start")
        try:
            connect(timeout=6)
            if not observed_cache.saved.wait(6):
                raise TimeoutError("TLS cache write not observed")
            if not ready.wait(6):
                raise TimeoutError("MQTT subscriptions not observed")
            s = client.socket()
            if s.version() != "TLSv1.3" or s.get_group_name() not in GROUPS:
                raise RuntimeError("unexpected TLS version or group")
            reused = s.session_reused
            events.append({"role": self.role, "event": "tls_mode_validated", "time_ns": perf_counter_ns(),
                           "version": s.version(), "group": s.get_group_name(), "cipher": s.cipher()[0],
                           "session_reused": reused, "requested_resumption": resume})
            record("probe_end")
            start, _, _ = observations["tcp_start"]
            tls, _, _ = observations["tls_start"]
            complete, upload_at_tls, download_at_tls = observations["tls_client_complete"]
            accepted_at, _, _ = observations["mqtt_connack_peer_accept_observed"]
            observed_at, _, _ = observations["serialized_ticket_at_cache"]
            settled, upload, download = observations["probe_end"]
            cached = observed_cache.backend.load()
            operations = list(observed_cache.operations)
            metrics = {
                "tcp_and_tls_cache_load_ns": tls - start,
                "tls_client_ns": complete - tls,
                "tls_client_thread_cpu_ns": handshake_cpu_ns,
                "client_start_to_connack_ns": accepted_at - start,
                "client_start_to_ticket_observation_ns": observed_at - start,
                "client_start_to_first_cache_save_return_ns": observed_cache.first_write_end - start,
                "probe_with_subscription_readiness_ns": settled - start,
                "cache_encoded_bytes": len(cached),
                "client_to_broker_stream_bytes_at_client_tls_complete": upload_at_tls,
                "broker_to_client_stream_bytes_at_client_tls_complete": download_at_tls,
                "client_to_broker_stream_bytes_through_probe": upload,
                "broker_to_client_stream_bytes_through_probe": download,
            }
            for operation in ("load", "clear", "save"):
                matching = [(wall, cpu) for name, wall, cpu in operations if name == operation]
                metrics[f"cache_{operation}_count"] = len(matching)
                metrics[f"cache_{operation}_wall_ns"] = sum(wall for wall, _ in matching)
                metrics[f"cache_{operation}_thread_cpu_ns"] = sum(cpu for _, cpu in matching)
            if not resume and reused:
                return "failure", metrics, events
            return "fallback" if resume and not reused else "success", metrics, events
        finally:
            disconnect()


def run(args):
    with ExitStack() as scope:
        current_block, fixtures = None, {}

        def attempt(case, block, ident):
            nonlocal current_block
            if block != current_block:
                scope.close()
                fixtures.clear()
                current_block = block
            role, mode = case.split("-")
            if case not in fixtures:
                fixture = Fixture(scope, role)
                if mode == "resumed":
                    result = fixture.probe(False)
                    if result[0] != "success":
                        raise RuntimeError("TLS enrollment failed")
                fixtures[case] = fixture
            return fixtures[case].probe(mode == "resumed")

        return collect(args, CASES, attempt)
