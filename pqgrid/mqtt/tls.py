"""Pinned OpenSSL TLS 1.3 backend with durable, context-bound session credentials.

TLS messages/key schedule remain OpenSSL's. Private CFFI serialization is isolated
here and tested against pyOpenSSL 26.5.1/cryptography 51.0.0. No early data is sent.
A negotiated hybrid group is required on EVERY connection, resumed or full.
"""
from __future__ import annotations

import hashlib
import ipaddress
import select
import socket
import ssl
import struct
import time
from pathlib import Path

from OpenSSL import SSL, crypto
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from ..wire import enc

HYBRID_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768"
TLS_CIPHERS = b"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
MAX_SESSION_DER = 1536
# Peer binding, full-auth time and ticket expiry (protocol clock), and certificate interval (host UTC).
CACHE_HEADER = struct.Struct("!32sQQqq")
MAX_CACHE_BYTES = MAX_SESSION_DER + CACHE_HEADER.size
CACHE_LIFETIME_S, FULL_AUTH_MAX_S = 86400, 604800


def _serialize(session):
    lib, ffi = SSL._lib, SSL._ffi
    n = lib.i2d_SSL_SESSION(session._session, ffi.NULL)
    if n <= 0 or n > MAX_SESSION_DER:
        return None
    buf = ffi.new("unsigned char[]", n)
    ptr = ffi.new("unsigned char **", buf)
    if lib.i2d_SSL_SESSION(session._session, ptr) != n:
        raise ssl.SSLError("TLS session serialization failed")
    return bytes(ffi.buffer(buf, n))


def _deserialize(raw, ctx):
    lib, ffi = SSL._lib, SSL._ffi
    if not 0 < len(raw) <= MAX_SESSION_DER:
        raise ValueError("invalid TLS cache size")
    buf = ffi.new("unsigned char[]", raw)
    ptr = ffi.new("const unsigned char **", buf)
    obj = lib.d2i_SSL_SESSION(ffi.NULL, ptr, len(raw))
    if obj == ffi.NULL:
        raise ValueError("invalid TLS session")
    session = SSL.Session.__new__(SSL.Session)
    session._session = ffi.gc(obj, lib.SSL_SESSION_free)
    session._context = ctx
    if ptr[0] != buf + len(raw):
        raise ValueError("trailing TLS session data")
    return session


class TLSContext:
    check_hostname = True
    minimum_version = maximum_version = ssl.TLSVersion.TLSv1_3

    def __init__(self, cas, cert, key):
        self._ca_der = tuple(cas)
        self._ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
        self._ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
        self._ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
        self._ctx.set_tls13_ciphersuites(TLS_CIPHERS)
        if SSL._lib.SSL_CTX_set1_curves_list(self._ctx._context, HYBRID_GROUPS.encode()) != 1:
            raise ssl.SSLError("cannot restrict TLS to hybrid key exchange")
        def verify(conn, cert, errno, depth, ok):
            if not ok:
                conn._verify_error = errno
            return ok
        self._ctx.set_verify(SSL.VERIFY_PEER, verify)
        store = self._ctx.get_cert_store()
        for der in cas:
            store.add_cert(crypto.X509.from_cryptography(x509.load_der_x509_certificate(der)))
        self._ctx.use_certificate_chain_file(cert)
        self._ctx.use_privatekey_file(key)
        self._ctx.check_privatekey()
        self._ctx.set_session_cache_mode(SSL.SESS_CACHE_CLIENT)
        # OpenSSL ssl.h: SSL_OP_ALLOW_NO_DHE_KEX is bit 10. Refuse a global
        # configuration that would advertise PSK-only key exchange.
        if self._ctx.set_options(0) & (1 << 10):
            raise ssl.SSLError("PSK-only TLS resumption is not permitted")
        SSL._lib.SSL_CTX_set_max_early_data(self._ctx._context, 0)
        identity = Path(cert).read_bytes()
        self._identity_chain = x509.load_pem_x509_certificates(identity)
        self.fingerprint = hashlib.sha256(enc([b"pqgrid/tls/v2", *cas, identity,
                                               HYBRID_GROUPS.encode(), TLS_CIPHERS])).digest()
        self.cache = None
        self.clock = time.time

    def get_ca_certs(self, binary_form=False):
        if not binary_form:
            raise NotImplementedError("only explicit DER trust anchors are exposed")
        return list(self._ca_der)

    def wrap_socket(self, raw, *, server_hostname, do_handshake_on_connect=True, session=None):
        try:
            wrapped = TLSSocket(self, raw, server_hostname, session)
            if do_handshake_on_connect:
                wrapped.do_handshake()
            return wrapped
        except BaseException:
            raw.close()
            raise


class TLSSocket:
    def __init__(self, ctx, raw, hostname, session):
        self._raw, self.context = raw, ctx
        self._conn = SSL.Connection(ctx._ctx, raw)
        self._conn.set_connect_state()
        param = SSL._lib.SSL_get0_param(self._conn._ssl)
        try:
            packed = ipaddress.ip_address(hostname).packed
            ok = SSL._lib.X509_VERIFY_PARAM_set1_ip(param, packed, len(packed))
        except ValueError:
            host = hostname.encode("idna")
            self._conn.set_tlsext_host_name(host)
            ok = SSL._lib.X509_VERIFY_PARAM_set1_host(param, host, len(host))
        if ok != 1:
            raise ssl.SSLError("cannot set peer identity verification")
        self._binding = hashlib.sha256(enc([ctx.fingerprint, hostname.encode(),
                                            str(raw.getpeername()[1]).encode()])).digest()
        self._last_der = None
        self._full_at = int(ctx.clock())
        self._cert_window = None
        self._handshaken = False
        authority = getattr(session, "_pqgrid_authority", None)
        cached = ctx.cache.load() if ctx.cache is not None else None
        if cached:
            try:
                authority = CACHE_HEADER.unpack_from(cached)
            except struct.error:
                authority = None
            ctx.cache.clear()
        if authority is not None:
            binding, full, exp, not_before, not_after = authority
            if (binding == self._binding and full <= ctx.clock() < min(exp, full + FULL_AUTH_MAX_S)
                    and not_before <= time.time() < not_after):
                try:
                    if cached:
                        session = _deserialize(cached[CACHE_HEADER.size:], ctx._ctx)
                    self._conn.set_session(session)
                    self._full_at, self._cert_window = full, (not_before, not_after)
                except (SSL.Error, ValueError):
                    pass  # unusable credential: do a full authenticated handshake

    def __getattr__(self, name):
        return getattr(self._raw, name)

    @property
    def session(self):
        session = self._conn.get_session()
        if session is not None and self._cert_window is not None:
            expiry = min(int(self.context.clock()) + CACHE_LIFETIME_S, self._full_at + FULL_AUTH_MAX_S)
            session._pqgrid_authority = (self._binding, self._full_at, expiry, *self._cert_window)
        return session

    @property
    def session_reused(self):
        return bool(SSL._lib.SSL_session_reused(self._conn._ssl))

    def get_group_name(self):
        return self._conn.get_group_name()

    def version(self):
        return self._conn.get_protocol_version_name()

    def cipher(self):
        return self._conn.get_cipher_name(), self.version(), self._conn.get_cipher_bits()

    def _call(self, op, *args):
        started = time.monotonic()
        while True:
            try:
                return op(*args)
            except (SSL.WantReadError, SSL.WantWriteError) as e:
                reading = isinstance(e, SSL.WantReadError)
                timeout = self._raw.gettimeout()
                if timeout == 0:
                    exc = ssl.SSLWantReadError if reading else ssl.SSLWantWriteError
                    raise exc(ssl.SSL_ERROR_WANT_READ if reading else ssl.SSL_ERROR_WANT_WRITE, "TLS retry") from e
                remaining = None if timeout is None else timeout - (time.monotonic() - started)
                if remaining is not None and remaining <= 0:
                    raise TimeoutError("TLS operation timed out") from e
                r, w, _ = select.select([self._raw] if reading else [], [] if reading else [self._raw], [], remaining)
                if not r and not w:
                    raise TimeoutError("TLS operation timed out") from e
            except SSL.ZeroReturnError:
                return b""
            except SSL.Error as e:
                code = getattr(self._conn, "_verify_error", None)
                if code is not None:
                    detail = {9: "certificate is not yet valid", 10: "certificate has expired",
                              62: "hostname mismatch"}.get(code, "certificate verify failed")
                    raise ssl.SSLCertVerificationError(code, detail) from e
                raise ssl.SSLError(str(e).upper().replace(" ", "_")) from e

    def do_handshake(self):
        self._call(self._conn.do_handshake)
        if self.version() != "TLSv1.3" or self.get_group_name() not in HYBRID_GROUPS.split(":"):
            self.close()
            raise ssl.SSLError("TLS 1.3 with fresh hybrid key exchange required")
        if self.session_reused:
            # TLS 1.3 resumption does not repeat X.509 verification. Also cover expiry during the handshake.
            before, after = self._cert_window
            now = time.time()
            if not before <= now < after:
                self.close()
                if now < before:
                    raise ssl.SSLCertVerificationError(9, "certificate is not yet valid")
                raise ssl.SSLCertVerificationError(10, "certificate has expired")
        else:
            chain = self._conn.get_verified_chain(as_cryptography=True) + self.context._identity_chain
            self._cert_window = (max(int(cert.not_valid_before_utc.timestamp()) for cert in chain),
                                 min(int(cert.not_valid_after_utc.timestamp()) for cert in chain))
            self._full_at = int(self.context.clock())
        self._handshaken = True

    def _capture(self):
        if self.context.cache is None or not self._handshaken:
            return
        session = self.session
        der = _serialize(session)
        if der and der != self._last_der:
            self.context.cache.save(CACHE_HEADER.pack(*session._pqgrid_authority) + der)
            self._last_der = der

    def recv(self, size, flags=0):
        value = self._call(self._conn.recv, size, flags)
        self._capture()  # recv processes post-handshake NewSessionTicket messages
        return value

    def send(self, data, flags=0):
        return self._call(self._conn.send, data, flags)

    def sendall(self, data, flags=0):
        view = memoryview(data)
        while view:
            view = view[self.send(view, flags):]

    def pending(self):
        return self._conn.pending()

    def close(self):
        self._raw.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _ca_files(files):
    return tuple(cert.public_bytes(Encoding.DER) for f in files
                 for cert in x509.load_pem_x509_certificates(Path(f).read_bytes()))


def device_context(ca_files, cert, key):
    return TLSContext(_ca_files(ca_files), cert, key)


def device_context_from_policy(policy, cert, key):
    return TLSContext(policy.ca_set, cert, key)


def utility_context(ca_files, cert, key):
    return TLSContext(_ca_files(ca_files), cert, key)
