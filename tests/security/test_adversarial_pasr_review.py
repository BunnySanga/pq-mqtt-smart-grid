"""Independent adversarial review: unavailable handles are not clone evidence."""
import os
import ssl

import pytest

from pqgrid.errors import HandshakeError, TicketError, TicketReusedError
from pqgrid.mqtt.utility_node import UtilityMqtt
from pqgrid.persistence.utility_db import open_utility
from pqgrid.wire import dec, enc


@pytest.fixture
def durable_world(world, tmp_path):
    node = open_utility(str(tmp_path / "review.db"), world.policy, world.u_static,
                        world.cmd_sk, lambda: world.t)
    world.utility, world.tickets, world.registry = node.endpoint, node.tickets, node.endpoint.registry
    transport = UtilityMqtt(node, ssl.create_default_context(), "localhost", 1,
                            clock=lambda: world.t)
    device = world.device(b"der-review", "der_ctrl")
    world.full(device)
    try:
        yield world, node, transport, device
    finally:
        node.db.close()


def test_random_handle_cannot_create_a_clone_alarm_or_revoke_a_device(durable_world):
    world, node, transport, device = durable_world
    current = device.ticket.blob
    fields = dec(device.resume_hello(), 10)
    fields[1] = b"\x02" + os.urandom(16)
    # An attacker need not know a PSK: arbitrary opaque handles reach the lookup.
    with pytest.raises(TicketReusedError):
        transport._handshake(device.id, enc(fields))
    assert transport.credential_misses == [(device.id, world.t)]
    assert not hasattr(transport, "ticket_reuse_alarms")
    assert node.endpoint.active(device.id)
    assert node.tickets.store.get(current) is not None
    world.resume(device)
    assert device.confirmed


def test_lost_nt_is_an_ordinary_recovery_event_not_clone_evidence(durable_world):
    world, node, transport, device = durable_world
    old = device.ticket.blob
    device.on_resume_server(world.utility.on_resume_hello(device.id, device.resume_hello()))
    world.utility.on_finished(device.id, device.finished())  # Commit succeeded; broker drops NT.
    assert node.tickets.store.get(old) is None and device.ticket.blob == old
    device._new_attempt()
    with pytest.raises(TicketReusedError):
        transport._handshake(device.id, device.resume_hello())
    assert transport.credential_misses == [(device.id, world.t)]
    assert node.endpoint.active(device.id)
    world.full(device)
    assert device.confirmed and node.tickets.store.get(device.ticket.blob) is not None


def test_forged_binder_cannot_replace_an_authenticated_pending_attempt(durable_world):
    world, node, transport, device = durable_world
    handle = device.ticket.blob
    rh = device.resume_hello()
    rs = world.utility.on_resume_hello(device.id, rh)
    pending = world.utility._pending[device.id]
    fields = dec(rh, 10)
    fields[2], fields[-1] = os.urandom(32), os.urandom(32)
    with pytest.raises(TicketError, match="binder invalid"):
        transport._handshake(device.id, enc(fields))
    assert world.utility._pending[device.id] is pending
    assert node.tickets.store.get(handle) is not None
    assert not transport.credential_misses
    device.on_resume_server(rs)
    device.on_final(world.utility.on_finished(device.id, device.finished()).final)
    assert device.confirmed


def test_credential_expiring_after_rs_cannot_commit_or_accept_alerts(durable_world):
    world, node, transport, device = durable_world
    handle, expires = device.ticket.blob, device.ticket.expires_at
    world.t = expires - 1
    device.on_resume_server(world.utility.on_resume_hello(device.id, device.resume_hello()))
    old_session = world.utility.current_session(device.id)
    world.t = expires
    with pytest.raises(TicketError, match="expired or superseded"):
        world.utility.on_finished(device.id, device.finished([
            (f"grid/der_ctrl/{device.id.decode()}/alert", os.urandom(16), b"must not be accepted")
        ]))
    assert world.utility.current_session(device.id) is old_session
    assert node.tickets.store.get(handle) is not None
    assert world.utility._seen_alerts.get(device.id) is None


def test_reprovision_between_rs_and_df_rejects_old_pending_key(durable_world):
    world, node, transport, device = durable_world
    device.on_resume_server(world.utility.on_resume_hello(device.id, device.resume_hello()))
    node.endpoint.registry._reprovision(node.endpoint.registry.get(device.id), int(world.t))
    with pytest.raises(HandshakeError, match="re-provisioned"):
        world.utility.on_finished(device.id, device.finished())
    assert world.utility.current_session(device.id) is None
