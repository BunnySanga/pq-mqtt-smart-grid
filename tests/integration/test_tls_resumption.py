"""Real TLS resumption after both TLS context and E2E RAM are discarded."""
from harness import plant, broker, requires_broker
from pqgrid.persistence.tls_cache import FlashTLSCache, SqlTLSCache
from pqgrid.wire import enc, u64
from pqgrid.mqtt.tls import CACHE_HEADER, FULL_AUTH_MAX_S
import pytest

pytestmark = requires_broker


def test_cold_device_and_utility_recovery_resumes_both_tls_links(plant):
    d = plant.add(b"der-0001", "der_ctrl")
    plant.publish_acl()
    plant.u.start()
    d.mq.connect()
    d.mq.establish()
    assert not d.mq.tls_resumed()
    assert not plant.u.c.socket().session_reused
    assert d.mq.c.socket().get_group_name() == "X25519MLKEM768"
    assert plant.u.c.socket().get_group_name() == "X25519MLKEM768"
    assert FlashTLSCache(d.d.flash).load() and SqlTLSCache(plant.node.db).load()
    old_handle = d.d.ticket.blob
    d.mq.disconnect()
    plant.restart_utility()
    plant.boot(d)  # discard context, SSLSession, E2E session and all ephemeral keys
    d.mq.connect()
    assert d.mq.tls_resumed() and plant.u.c.socket().session_reused
    assert d.mq.c.socket().get_group_name() == "X25519MLKEM768"
    assert plant.u.c.socket().get_group_name() == "X25519MLKEM768"
    d.mq.establish()
    assert d.d.confirmed and d.d.ticket.blob != old_handle
    assert len(plant.node.tickets.store) == 1


def test_corrupted_tls_cache_falls_back_to_full_hybrid_tls(plant):
    d = plant.add(b"der-0001", "der_ctrl")
    plant.publish_acl()
    plant.u.start()
    FlashTLSCache(d.d.flash).save(b"corrupted")
    d.mq.connect()
    assert not d.mq.tls_resumed()
    assert d.mq.c.socket().get_group_name() == "X25519MLKEM768"


@pytest.mark.parametrize("invalid", ["expired", "chain_age", "binding", "der_trailing", "legacy"])
def test_invalid_persisted_tls_authority_requires_full_hybrid_tls(plant, invalid):
    d = plant.add(b"der-0001", "der_ctrl")
    plant.publish_acl()
    plant.u.start()
    d.mq.connect()
    d.mq.establish()
    d.mq.disconnect()
    cache = FlashTLSCache(d.d.flash)
    raw = cache.load()
    binding, full, exp, not_before, not_after = CACHE_HEADER.unpack_from(raw)
    der = raw[CACHE_HEADER.size:]
    now = d.d.now()
    if invalid == "expired":
        exp = now
    elif invalid == "chain_age":
        full, exp = now - FULL_AUTH_MAX_S, now + 3600
    elif invalid == "binding":
        binding = bytes([binding[0] ^ 1]) + binding[1:]
    elif invalid == "der_trailing":
        der += b"trailing"
    if invalid == "legacy":  # pre-date-check credential: fall back once, even with a current binding
        cache.save(enc([binding, u64(full), u64(exp), der]))
    else:
        cache.save(CACHE_HEADER.pack(binding, full, exp, not_before, not_after) + der)
    plant.boot(d)
    d.mq.connect()
    assert not d.mq.tls_resumed()
    assert d.mq.c.socket().get_group_name() == "X25519MLKEM768"
    # TLS fallback does not silently discard independently valid E2E credentials.
    d.mq.establish()
    assert d.d.confirmed
