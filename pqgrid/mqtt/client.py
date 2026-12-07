"""Shared MQTT subscription readiness and TLS transport for both broker-facing connections."""
import socket
from threading import Event

import paho.mqtt.client as mqtt

from ..errors import PqgridError


class TransportError(PqgridError):
    pass


class Subscriptions:
    """Match each SUBACK to this connection's request. One batch contains all required QoS 1 filters."""

    def __init__(self, errors):
        self.errors = errors
        self.ready, self.finished = Event(), Event()
        self.granted: set[str] = set()
        self.pending: dict[int, list[str]] = {}
        self.reset()

    def reset(self):
        self.ready.clear()
        self.finished.clear()
        self.granted.clear()
        self.pending.clear()
        self.required_mid = None
        self.failure = None

    def disconnected(self, reason="MQTT disconnected"):
        failure = self.failure or reason
        self.reset()
        self.failure = failure
        self.finished.set()

    def refused(self, message, required=True):
        self.errors.append(message)
        if required:
            self.failure = message
            self.finished.set()

    def subscribe(self, client, filters, *, required=False):
        rc, mid = client.subscribe(filters)
        if rc != mqtt.MQTT_ERR_SUCCESS:
            self.refused(f"SUBSCRIBE failed: {mqtt.error_string(rc)}", required)
            return
        self.pending[mid] = [topic for topic, _ in filters]
        if required:
            self.required_mid = mid

    def acknowledge(self, mid, codes):
        topics = self.pending.pop(mid, None)
        if topics is None:
            return False
        required = mid == self.required_mid
        if required:
            self.required_mid = None
        if len(codes) != len(topics):
            self.refused(f"SUBACK has {len(codes)} grants for {len(topics)} filters", required)
            return False
        accepted = True
        for topic, code in zip(topics, codes):
            if code != 1:
                self.refused(f"subscription refused: {topic} requires QoS 1, got {code}", required)
                accepted = False
            else:
                self.granted.add(topic)
        if required and accepted:
            self.ready.set()
            self.finished.set()
            return True
        return False

    def wait(self, client, timeout):
        if self.finished.wait(timeout) and self.ready.is_set():
            return
        error = self.failure or ("no CONNACK" if self.required_mid is None else "no required SUBACK")
        client.disconnect()
        client.loop_stop()
        self.disconnected(error)  # a failed loop need not have delivered a disconnect callback
        raise TransportError(error)


class ResumingClient(mqtt.Client):
    tls_session = None

    def _thread_main(self) -> None:
        # Paho 2.1.0 creates a wakeup socket pair in loop_start(). Dispose of that
        # pair before publishing that the thread has stopped. MQTT transport
        # lifetime still follows Paho's disconnect and reconnect handling.
        try:
            self.loop_forever(retry_first_connection=True)
        finally:
            try:
                self._reset_sockets(sockpair_only=True)
            finally:
                self._thread = None

    def replace_context(self, ctx):
        # Persistence backend survives CA rotation; fingerprint validation discards
        # credentials from the previous identity/trust configuration.
        if hasattr(ctx, "cache") and self._ssl_context is not None:
            ctx.cache = getattr(self._ssl_context, "cache", None)
            ctx.clock = getattr(self._ssl_context, "clock", ctx.clock)
        self._ssl_context = ctx
        self.tls_session = None

    def _ssl_wrap_socket(self, tcp_sock):
        try:
            tcp_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s = self._ssl_context.wrap_socket(tcp_sock, server_hostname=self._host,
                                              do_handshake_on_connect=False)
            s.settimeout(self._connect_timeout)
            s.do_handshake()
            return s
        except BaseException:
            tcp_sock.close()  # including certificate/cache errors, before ownership reaches paho
            raise
