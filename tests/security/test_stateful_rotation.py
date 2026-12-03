"""Attacks and interruptions specific to the stateful PASR replacement."""
import dataclasses
import os

import pytest

from conftest import World
from pqgrid.e2e.handshake import UtilityEndpoint
from pqgrid.errors import HandshakeError, TicketError, TicketReusedError
from pqgrid.wire import dec, enc


def ready(world):
    d = world.device(b"der-0001", "der_ctrl")
    world.full(d)
    return d


def test_recorded_rh_does_not_consume_and_old_df_fails_fresh_challenge(world):
    d = ready(world)
    old_df = d.finished()
    handle = d.ticket.blob
    rh = d.resume_hello()
    world.utility.on_resume_hello(d.id, rh)
    assert world.tickets.store.get(handle) is not None
    # The old completed DF is superseded once a new session commits; during
    # this pending attempt it can at most retrieve its old cached response.
    world.utility._dup._d.clear()
    with pytest.raises(HandshakeError, match="key confirmation"):
        world.utility.on_finished(d.id, old_df)
    assert world.tickets.store.get(handle) is not None
    world.utility = UtilityEndpoint(world.policy, world.u_static, world.registry,
                                   clock=lambda: world.t, tickets=world.tickets)
    d._new_attempt()
    world.resume(d)
    assert d.confirmed


def test_commit_then_lost_nt_and_server_restart_requires_full_auth(world):
    d = ready(world)
    parent = d.ticket
    d.on_resume_server(world.utility.on_resume_hello(d.id, d.resume_hello()))
    world.utility.on_finished(d.id, d.finished())  # NT lost
    assert d.ticket is parent
    world.utility = UtilityEndpoint(world.policy, world.u_static, world.registry,
                                   clock=lambda: world.t, tickets=world.tickets)
    d._new_attempt()
    with pytest.raises(TicketReusedError):
        world.resume(d)
    world.full(d)
    assert d.confirmed and len(world.tickets.store) == 1


def test_same_id_version_changed_policy_contents_cannot_resume(world):
    d = ready(world)
    new = dataclasses.replace(world.policy, activate_at=world.policy.activate_at + 1)
    assert new.info() == world.policy.info() and new.digest() != world.policy.digest()
    world.utility.install_policy(new)
    with pytest.raises(TicketError, match="different policy"):
        world.resume(d)
    d.install_policy(new)
    assert not d.can_resume()
    world.full(d)
    assert d.confirmed


def test_policy_change_between_rs_and_df_refuses_commit(world):
    d = ready(world)
    handle = d.ticket.blob
    d.on_resume_server(world.utility.on_resume_hello(d.id, d.resume_hello()))
    world.utility.install_policy(dataclasses.replace(world.policy, activate_at=1))
    with pytest.raises(HandshakeError, match="policy changed"):
        world.utility.on_finished(d.id, d.finished())
    assert world.tickets.store.get(handle) is not None


def test_invalid_df_cannot_replace_credential(world):
    d = ready(world)
    handle = d.ticket.blob
    d.on_resume_server(world.utility.on_resume_hello(d.id, d.resume_hello()))
    parts = dec(d.finished(), 3)
    parts[1] = os.urandom(32)
    with pytest.raises(HandshakeError, match="key confirmation"):
        world.utility.on_finished(d.id, enc(parts))
    assert world.tickets.store.get(handle) is not None
    d.on_final(world.utility.on_finished(d.id, d.finished()).final)
    assert world.tickets.store.get(handle) is None


def test_revocation_blocks_both_authentication_paths_and_cached_finished(world):
    d = ready(world)
    df = d.finished()
    world.utility.revoke_device(d.id)
    assert len(world.tickets.store) == 0
    for call in (lambda: world.utility.on_finished(d.id, df),
                 lambda: world.utility.on_resume_hello(d.id, d.resume_hello()),
                 lambda: world.utility.on_client_hello(d.id, d.client_hello())):
        with pytest.raises(HandshakeError, match="revoked"):
            call()


def test_superseded_cached_df_cannot_restore_old_authority(world):
    d = ready(world)
    old_df = d.finished()
    world.full(d)
    current = d.ticket.blob
    with pytest.raises(HandshakeError, match="superseded"):
        world.utility.on_finished(d.id, old_df)
    assert world.tickets.store.get(current) is not None


def test_stolen_psk_cannot_authenticate_as_another_device(world):
    d = ready(world)
    other = world.device(b"der-0002", "der_ctrl")
    world.full(other)
    other.ticket = d.ticket
    with pytest.raises(TicketError, match="identity mismatch"):
        world.resume(other)
    assert world.utility.current_session(d.id) is not None


def test_reprovision_generation_alone_invalidates_a_retained_credential(world):
    d = ready(world)
    # Even the registry-only step must invalidate authority before cleanup of
    # credentials/sessions. Same class/key: no other binding can mask this check.
    world.registry._reprovision(world.registry.get(d.id), int(world.t))
    with pytest.raises(TicketError, match="earlier provisioning"):
        world.resume(d)


def test_inconsistent_credential_class_is_refused_before_a_response(world):
    # Defense in depth for inconsistent stored metadata. Both classes permit PSK,
    # so checking only the requested mode would not detect the class mismatch.
    d = world.device(b"meter-0001", "smart_meter")
    world.full(d)
    original = world.tickets.store.get(d.ticket.blob)
    world.tickets.store.replace(dataclasses.replace(original, dclass="c2_meter"), None)
    with pytest.raises(TicketError, match="earlier provisioning"):
        world.utility.on_resume_hello(d.id, d.resume_hello())
