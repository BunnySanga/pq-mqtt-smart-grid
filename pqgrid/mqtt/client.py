"""Shared paho 2.1.0 TLS wrapper for both broker-facing connections."""
import socket
import paho.mqtt.client as mqtt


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
