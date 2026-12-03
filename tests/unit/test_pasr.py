"""Stateful credential storage, CAS rotation and domain separation."""
import dataclasses
import pytest
from pqgrid.e2e import keys
from pqgrid.errors import TicketReusedError
from pqgrid.pasr import CredentialStore, TicketIssuer, Ticket


def test_handle_contains_no_secret_and_store_roundtrips(world):
    d = world.device(b"meter-0001", "smart_meter")
    world.full(d)
    t = world.tickets.store.get(d.ticket.blob)
    assert len(t.blob) == 17 and t.blob == b"\x02" + t.ticket_id
    assert t.psk not in t.blob and Ticket.decode(t.encode()) == t
    assert t.policy_digest == world.policy.digest()


def test_rotation_cas_rejects_a_stale_parent_and_bounds_state(world):
    d = world.device(b"meter-0001", "smart_meter")
    world.full(d)
    old = world.tickets.store.get(d.ticket.blob)
    for _ in range(100):
        world.resume(d)
    current = world.tickets.store.get(d.ticket.blob)
    assert current.generation == 100 and current.auth_generation == old.auth_generation
    assert len(world.tickets.store) == 1
    with pytest.raises(TicketReusedError):
        world.tickets.store.replace(old, old.blob)
    assert world.tickets.store.get(current.blob) == current


def test_empty_store_is_not_replaced():
    store = CredentialStore()
    assert TicketIssuer(store).store is store


def test_resumption_keys_are_separated():
    root, tid = b"r" * 32, b"t" * 16
    assert len({keys.binder_key(root), keys.new_ticket_key(root), keys.resumption_psk(root, tid),
                keys.fin_key(root)}) == 4
