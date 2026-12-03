"""Stateful PASR v3: one secret credential per device, selected by a public handle.
RH validates without consuming. Only verified DF may atomically replace it.
Ticket/blob names remain API names; there is no sealed ticket or STEK here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from threading import RLock
from ..e2e import keys
from ..e2e.session import Session
from ..errors import PolicyError, TicketError, TicketReusedError
from ..policy.model import Policy, ResumeMode
from ..registry import Registry
from ..suite import hkem
from ..suite.kdf import ct_eq, mac
from ..suite.rand import random_bytes
from ..wire import dec, enc, r64, u64

VERSION = b"\x02"
TICKET_ID_LEN, PSK_LEN = 16, 32


@dataclass(frozen=True)
class Ticket:
    ticket_id: bytes
    device_id: bytes
    dclass: str
    policy_info: bytes
    fw_version: int
    resume_mode: ResumeMode
    issued_at: int
    expires_at: int
    chain_expires_at: int
    psk: bytes = field(repr=False)
    policy_digest: bytes = b""
    provisioned_at: int = 0
    auth_generation: bytes = b""
    generation: int = 0

    @property
    def blob(self) -> bytes:
        return VERSION + self.ticket_id

    def encode(self) -> bytes:
        return enc([self.ticket_id, self.device_id, self.dclass.encode(), self.policy_info,
                    u64(self.fw_version), self.resume_mode.value.encode(), u64(self.issued_at),
                    u64(self.expires_at), u64(self.chain_expires_at), self.psk, self.policy_digest,
                    u64(self.provisioned_at), self.auth_generation, u64(self.generation)])

    @classmethod
    def decode(cls, raw: bytes) -> Ticket:
        tid, did, dc, pi, fw, mode, issued, exp, chain, psk, pd, prov, ag, gen = dec(raw, 14)
        if len(tid) != 16 or len(psk) != 32 or len(pd) != 32 or len(ag) != 16:
            raise TicketError("invalid credential record")
        return cls(tid, did, dc.decode(), pi, r64(fw), ResumeMode(mode.decode()), r64(issued),
                   r64(exp), r64(chain), psk, pd, r64(prov), ag, r64(gen))


class CredentialStore:
    """Bounded RAM store for simulations; SqlCredentials provides durable CAS."""
    def __init__(self):
        self._records: dict[bytes, Ticket] = {}
        self._handles: dict[bytes, bytes] = {}
        self.lock = RLock()

    def get(self, blob: bytes) -> Ticket | None:
        with self.lock:
            return self._records.get(self._handles.get(blob))

    def replace(self, t: Ticket, parent: bytes | None) -> None:
        with self.lock:
            old = self._records.get(t.device_id)
            if parent is not None and (old is None or old.blob != parent):
                raise TicketReusedError("credential superseded: full authentication required")
            if old is not None:
                self._handles.pop(old.blob, None)
            self._records[t.device_id] = t
            self._handles[t.blob] = t.device_id

    def invalidate(self, device_id: bytes) -> None:
        with self.lock:
            old = self._records.pop(device_id, None)
            if old is not None:
                self._handles.pop(old.blob, None)

    def __len__(self) -> int:
        return len(self._records)


class TicketIssuer:
    def __init__(self, store: CredentialStore | None = None):
        self.store = CredentialStore() if store is None else store

    def issue(self, s: Session, lifetime_s: int, now: int) -> tuple[bytes, bytes, int]:
        """Called after DF verification. Commit the replacement before replying."""
        parent = self.store.get(s.resume_parent) if s.resume_parent is not None else None
        if s.resume_parent is not None and (parent is None or now >= parent.expires_at):
            raise TicketError("credential expired or superseded during handshake")
        tid = random_bytes(TICKET_ID_LEN)
        expires = min(now + lifetime_s, s.chain_expires)
        if expires <= now or len(s.policy_digest) != 32:
            raise TicketError("invalid credential lifetime or policy binding")
        t = Ticket(tid, s.device_id, s.dclass, s.policy_info, s.fw_version, s.resume_mode,
                   now, expires, s.chain_expires, keys.resumption_psk(s.k_master, tid),
                   s.policy_digest, s.provisioned_at,
                   parent.auth_generation if parent else random_bytes(16),
                   parent.generation + 1 if parent else 0)
        self.store.replace(t, s.resume_parent)
        s.credential_handle = t.blob
        return tid, t.blob, expires

    def invalidate(self, device_id: bytes) -> None:
        self.store.invalidate(device_id)

    def redeem(self, *, blob: bytes, topic_id: bytes, claimed_id: bytes, policy_info: bytes, fw_version: int,
               mode: bytes, pk_e: bytes, binder: bytes, binder_input: bytes, registry: Registry, policy: Policy,
               now: int) -> Ticket:
        if len(blob) != 17 or blob[:1] != VERSION:
            raise TicketError("unsupported credential: full authentication required")
        t = self.store.get(blob)
        if t is None:
            raise TicketReusedError("credential unknown or superseded: full authentication required")
        if not (ct_eq(t.device_id, topic_id) and ct_eq(t.device_id, claimed_id)):
            raise TicketError("credential/device identity mismatch")
        rec = registry.get(t.device_id)
        if rec is None or not rec.active:
            raise TicketError("device unknown or revoked")
        if rec.dclass != t.dclass or rec.provisioned_at != t.provisioned_at:
            raise TicketError("credential belongs to an earlier provisioning")
        if not (now < t.expires_at and now < t.chain_expires_at):
            raise TicketError("credential expired")
        if not (ct_eq(t.policy_info, policy_info) and ct_eq(policy_info, policy.info())
                and ct_eq(t.policy_digest, policy.digest())):
            raise TicketError("credential issued under a different policy")
        if t.fw_version != fw_version:
            raise TicketError("credential issued for different firmware")
        try:
            current = policy.profile(t.dclass).resume
        except PolicyError as e:
            raise TicketError("resume mode does not match policy") from e
        if not (mode == t.resume_mode.value.encode() and t.resume_mode is current
                and current is not ResumeMode.NONE):
            raise TicketError("resume mode does not match policy")
        if len(pk_e) != (hkem.PK_LEN if current is ResumeMode.PSK_KEM else 0):
            raise TicketError("resume key does not match policy")
        if not ct_eq(mac(keys.binder_key(t.psk), binder_input), binder):
            raise TicketError("binder invalid")
        return t
