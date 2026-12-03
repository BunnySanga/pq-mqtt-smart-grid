"""One bounded, secret TLS cache slot per connection owner."""
from hashlib import sha256
from ..mqtt.tls import MAX_CACHE_BYTES

T_TLS_SESSION = 9  # flash record type; FOTA uses 20+


class MemoryTLSCache:
    def __init__(self):
        self.raw = None

    def load(self):
        return self.raw

    def save(self, raw):
        if len(raw) > MAX_CACHE_BYTES:
            raise ValueError("TLS credential exceeds cache budget")
        self.raw = raw

    def clear(self):
        self.raw = None


class FlashTLSCache:
    def __init__(self, flash):
        self.flash = flash

    def load(self):
        first, second = (self.flash.store.get(t) for t in (T_TLS_SESSION, T_TLS_SESSION + 1))
        if first is None or second is None or len(first) < 32 or len(second) < 32:
            return None
        raw = first[32:] + second[32:]
        if len(raw) > MAX_CACHE_BYTES or first[:32] != second[:32] or sha256(raw).digest() != first[:32]:
            return None  # interrupted two-record update: full TLS, never a torn secret
        return raw

    def save(self, raw):
        if len(raw) > MAX_CACHE_BYTES:
            raise ValueError("TLS credential exceeds flash budget")
        digest, half = sha256(raw).digest(), MAX_CACHE_BYTES // 2
        self.flash.store.put(T_TLS_SESSION, b"", digest + raw[:half])
        self.flash.store.put(T_TLS_SESSION + 1, b"", digest + raw[half:])

    def clear(self):
        for t in (T_TLS_SESSION, T_TLS_SESSION + 1):
            if self.flash.store.get(t) is not None:
                self.flash.store.delete(t)


class SqlTLSCache:
    def __init__(self, db):
        self.db = db

    def load(self):
        row = self.db.one("SELECT credential FROM tls_cache WHERE id=1")
        return row[0] if row else None

    def save(self, raw):
        if len(raw) > MAX_CACHE_BYTES:
            raise ValueError("TLS credential exceeds cache budget")
        self.db.execute("INSERT OR REPLACE INTO tls_cache VALUES (1, ?)", (raw,))

    def clear(self):
        if self.load() is not None:
            self.db.execute("DELETE FROM tls_cache WHERE id=1")
