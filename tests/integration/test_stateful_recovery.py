"""Recovery correctness for the study's PSK+KEM meter, using the real broker and host clock."""
from dataclasses import replace
from hashlib import sha256
import socket
import threading
import time

from OpenSSL import SSL
import pytest

from conftest import replace_class
from harness import broker, plant, requires_broker, wait_for
from pqgrid.mqtt import topics
from pqgrid.mqtt.client import TransportError
from pqgrid.mqtt.device_node import DeviceMqtt
from pqgrid.persistence.tls_cache import FlashTLSCache, SqlTLSCache
from pqgrid.policy import ResumeMode, validate
from pqgrid.suite import aead
from pqgrid.wire import peek_tag

pytestmark = requires_broker
DID, CLASS = b"meter-0001", "smart_meter"


def enroll(plant, **settings):
    classes = replace_class(plant.policy, CLASS, resume=ResumeMode.PSK_KEM, **settings)
    plant.policy = replace(plant.policy, classes=classes)
    validate(plant.policy)
    plant.node.endpoint.install_policy(plant.policy)
    plant.policy_art = plant.sign_policy(plant.policy)
    dev = plant.add(DID, CLASS)
    plant.publish_acl()
    plant.u.start()
    dev.mq.connect()
    first = dev.mq.send_alert(b"SAG", b"first bundle")
    dev.mq.establish()
    assert dev.d.confirmed and not dev.outbox.queued()
    assert plant.node.db.alert_payload(DID, first) == b"first bundle"
    assert FlashTLSCache(dev.d.flash).load() and SqlTLSCache(plant.node.db).load()
    return dev, first


def assert_links(plant, dev, *, device_tls, utility_tls):
    for node, reused in ((dev.mq, device_tls), (plant.u, utility_tls)):
        sock = node.c.socket()
        assert sock.version() == "TLSv1.3" and sock.get_group_name() == "X25519MLKEM768"
        assert sock.session_reused is reused
        assert node.connected.is_set()
    assert dev.mq._subscriptions.granted == {
        topics.hs_down(DID), topics.control(CLASS, DID), f"pqgrid/fota/{CLASS}/+/+/manifest/+"}
    assert plant.u._subscriptions.granted == set(topics.UTILITY_SUBSCRIPTIONS)


def trace_requests(monkeypatch, dev):
    requests = []
    publish = dev.mq._publish

    def record(topic, payload):
        if topic == topics.hs_up(DID):
            requests.append((peek_tag(payload), time.monotonic(), sha256(payload).digest()))
        return publish(topic, payload)

    monkeypatch.setattr(dev.mq, "_publish", record)
    return requests


def assert_established(plant, dev, parent):
    session = plant.node.endpoint.current_session(DID)
    assert session is not None and dev.d.confirmed and dev.d.session.sid == session.sid
    assert session.resume_parent == parent
    assert session.credential_handle == dev.d.ticket.blob
    assert plant.node.tickets.store.get(dev.d.ticket.blob) is not None
    assert len(plant.node.tickets.store) == 1


@pytest.mark.parametrize("unavailable", ["neither", "device", "utility", "broker"])
def test_cold_recovery_identifies_each_tls_link_and_e2e(plant, monkeypatch, unavailable):
    dev, _ = enroll(plant)
    parent = dev.d.ticket.blob
    dev.mq.disconnect()
    plant.u.stop()
    if unavailable == "broker":
        plant.b.restart()  # new broker TLS keys, same PKI and persistent MQTT sessions
    elif unavailable == "device":
        FlashTLSCache(dev.d.flash).clear()
    elif unavailable == "utility":
        SqlTLSCache(plant.node.db).clear()

    offers = []
    set_session = SSL.Connection.set_session

    def offered(conn, session):
        result = set_session(conn, session)
        offers.append(True)
        return result

    monkeypatch.setattr(SSL.Connection, "set_session", offered)
    start = time.monotonic()
    plant.restart_utility()
    assert len(offers) == int(unavailable != "utility")
    plant.boot(dev)
    dev.mq.connect()
    assert len(offers) == int(unavailable != "utility") + int(unavailable != "device")
    assert_links(plant, dev, device_tls=unavailable not in ("device", "broker"),
                 utility_tls=unavailable not in ("utility", "broker"))
    requests = trace_requests(monkeypatch, dev)
    aid = dev.mq.send_alert(b"SAG", b"cold recovery")
    dev.mq.establish()
    assert [tag for tag, _, _ in requests] == [b"RH", b"DF"]
    assert_established(plant, dev, parent)
    assert not dev.outbox.queued() and plant.node.db.alert_payload(DID, aid) == b"cold recovery"
    assert time.monotonic() - start < plant.u.c.connect_timeout + dev.mq.c.connect_timeout + 2


def test_warm_reconnect_waits_for_filters_and_retains_live_e2e(plant, monkeypatch):
    dev, _ = enroll(plant)
    session = dev.d.session
    utility_session = plant.node.endpoint.current_session(DID)
    utility_socket = plant.u.c.socket()
    handle = dev.d.ticket.blob
    requests = trace_requests(monkeypatch, dev)
    dev.mq.disconnect()
    dev.mq.connect()
    assert dev.mq.session_present
    assert plant.u.c.socket() is utility_socket
    assert_links(plant, dev, device_tls=True, utility_tls=False)
    dev.mq.tick()
    aid = dev.mq.send_alert(b"SAG", b"warm recovery")
    assert wait_for(lambda: not dev.outbox.queued())
    assert plant.node.db.alert_payload(DID, aid) == b"warm recovery"
    assert not requests and dev.d.session is session and dev.d.ticket.blob == handle
    assert plant.node.endpoint.current_session(DID) is utility_session


@pytest.mark.parametrize("settings", [{"reply_timeout": 0.5}, {}], ids=["study", "runtime-default"])
def test_expired_e2e_falls_back_within_runtime_retry_budget(plant, monkeypatch, settings):
    dev, _ = enroll(plant, ticket_lifetime_s=2)
    expires = dev.d.ticket.expires_at
    dev.mq.disconnect()
    plant.restart_utility()
    plant.boot(dev)
    # Plant normally shortens the wait for CI. Use the study settings or the ordinary runtime constructor.
    dev.mq = DeviceMqtt(dev.d, dev.proc, dev.outbox, None, "localhost", plant.b.port,
                        trust=dev.mq.trust, fota=dev.fota, **settings)
    dev.mq.connect()
    assert_links(plant, dev, device_tls=True, utility_tls=True)
    assert wait_for(lambda: time.time() >= expires, timeout=3)
    assert dev.d.can_resume()  # the utility makes the expiry decision
    tries = dev.mq.tries
    assert tries == 3
    requests = trace_requests(monkeypatch, dev)
    aid = dev.mq.send_alert(b"SAG", b"after expiry")
    dev.mq.establish()
    ended = time.monotonic()
    assert [tag for tag, _, _ in requests] == [b"RH"] * tries + [b"CH", b"DF"]
    assert len({digest for _, _, digest in requests[:tries]}) == 1
    assert_established(plant, dev, None)
    assert not dev.outbox.queued() and plant.node.db.alert_payload(DID, aid) == b"after expiry"
    budget = tries * dev.mq.reply_timeout
    waited = requests[tries][1] - requests[0][1]
    total = ended - requests[0][1]
    # One exhausted resume exchange, then at most two full-auth reply budgets. Allow local scheduling.
    assert budget <= waited < budget + 1
    assert total < 3 * budget + 1
    print(f"R13 RH wait {waited:.3f}s, through verified full ACK {total:.3f}s, "
          f"{tries} attempts x {dev.mq.reply_timeout:.1f}s")


def test_expiry_between_resume_reply_and_finished_refuses_the_bundle(plant, monkeypatch):
    dev, first = enroll(plant, ticket_lifetime_s=3)
    parent, expires = dev.d.ticket.blob, dev.d.ticket.expires_at
    dev.mq.disconnect()
    plant.boot(dev)
    dev.mq.connect()
    aid = dev.mq.send_alert(b"SAG", b"pending at expiry")
    send = dev.mq._publish
    tags = []

    def wait_at_finished(topic, payload):
        if topic == topics.hs_up(DID):
            tag = peek_tag(payload)
            tags.append(tag)
            if tag == b"DF":
                assert time.time() < expires
                assert wait_for(lambda: time.time() >= expires, timeout=4)
        return send(topic, payload)

    dev.mq.tries, dev.mq.reply_timeout = 1, 0.5
    with monkeypatch.context() as delay:
        delay.setattr(dev.mq, "_publish", wait_at_finished)
        with pytest.raises(TransportError, match="no answer to the finished"):
            dev.mq.tick()
    assert tags == [b"RH", b"DF"] and dev.mq.flush(2)
    assert any("expired or superseded" in msg for msg in plant.u.refused)
    assert plant.node.db.alert_payload(DID, first) == b"first bundle"
    assert plant.node.db.alert_payload(DID, aid) is None
    assert dev.outbox.queued() == [(topics.alert(CLASS, DID), aid, b"pending at expiry")]
    assert not dev.d.confirmed and dev.d.ticket.blob == parent

    retry = trace_requests(monkeypatch, dev)

    def recovered():
        dev.mq.tick()
        return dev.d.confirmed

    # The first failed tick schedules one class backoff, then RH times out and full auth can run.
    bound = dev.d.profile.backoff_base_s + 3 * dev.mq.tries * dev.mq.reply_timeout + 1
    started = time.monotonic()
    assert wait_for(recovered, timeout=bound) and time.monotonic() - started < bound
    assert [tag for tag, _, _ in retry] == [b"RH", b"CH", b"DF"]
    assert_established(plant, dev, None)
    assert not dev.outbox.queued() and plant.node.db.alert_payload(DID, aid) == b"pending at expiry"


@pytest.mark.parametrize("committed", [False, True], ids=["before-commit", "lost-final"])
def test_interrupted_bundle_recovers_from_flash_and_sqlite(plant, monkeypatch, committed):
    pairs = []
    seal = aead.seal

    def record_seal(alg, key, nonce, pt, aad):
        pairs.append(sha256(key + nonce).digest())
        return seal(alg, key, nonce, pt, aad)

    monkeypatch.setattr(aead, "seal", record_seal)
    dev, first = enroll(plant)
    parent = dev.d.ticket.blob
    dev.mq.disconnect()
    plant.boot(dev)
    dev.mq.connect()
    aid = dev.mq.send_alert(b"SAG", b"interrupted bundle")
    requests = trace_requests(monkeypatch, dev)
    handshake, publish = plant.u._handshake, plant.u._publish
    finals = []

    def receive(did, payload):
        if committed or peek_tag(payload) != b"DF":
            return handshake(did, payload)

    def reply(did, topic, payload):
        if topic == topics.hs_down(DID) and peek_tag(payload) == b"NT":
            finals.append(sha256(payload).digest())
        else:
            return publish(did, topic, payload)

    dev.mq.tries, dev.mq.reply_timeout = 2, 0.5
    with monkeypatch.context() as loss:
        loss.setattr(plant.u, "_handshake", receive)
        loss.setattr(plant.u, "_publish", reply)
        with pytest.raises(TransportError, match="no answer to the finished"):
            dev.mq.establish()
        assert dev.mq.flush(2)  # Mosquitto PUBACKed both copies of the finished message
    assert [tag for tag, _, _ in requests] == [b"RH", b"DF", b"DF"]
    assert requests[1][2] == requests[2][2]
    assert (len(finals), len(set(finals))) == ((2, 1) if committed else (0, 0))
    assert not plant.u.credential_misses and plant.node.endpoint.active(DID)
    assert (plant.node.tickets.store.get(parent) is None) is committed
    authority_before_restart = plant.node.endpoint.current_session(DID).credential_handle
    assert plant.node.db.alert_payload(DID, aid) == (b"interrupted bundle" if committed else None)
    assert not dev.d.confirmed and dev.d.ticket.blob == parent
    assert dev.outbox.queued() == [(topics.alert(CLASS, DID), aid, b"interrupted bundle")]

    dev.mq.disconnect()
    plant.restart_utility()
    plant.boot(dev)
    dev.mq.connect()
    assert_links(plant, dev, device_tls=True, utility_tls=True)
    assert not plant.node.endpoint._pending and dev.d.session is None
    again = trace_requests(monkeypatch, dev)
    dev.mq.reply_timeout = 0.5
    count_before_recovery = len(pairs)
    dev.mq.establish()
    assert again[0][2] != requests[0][2]  # fresh attempt after power-on
    expected = [b"RH"] * dev.mq.tries + [b"CH", b"DF"] if committed else [b"RH", b"DF"]
    assert [tag for tag, _, _ in again] == expected
    assert_established(plant, dev, None if committed else parent)
    assert plant.node.tickets.store.get(authority_before_restart) is None
    assert not dev.outbox.queued() and dev.mq._replies.empty()
    assert len(pairs) > count_before_recovery > 0
    assert len(set(pairs)) == len(pairs), "a fresh encryption reused a key/nonce pair"
    plant.restart_utility()
    rows = plant.node.db.execute("SELECT alert_id,payload FROM alert_inbox WHERE device_id=? ORDER BY rowid", (DID,))
    assert rows == [(first, b"first bundle"), (aid, b"interrupted bundle")]


@pytest.mark.parametrize("role", ["device", "utility"])
def test_stalled_tls_handshake_obeys_client_connect_timeout(plant, role):
    dev = plant.add(DID, CLASS)
    node = dev.mq if role == "device" else plant.u
    connect = node.connect if role == "device" else node.start
    limit = node.c.connect_timeout
    stop, received = threading.Event(), threading.Event()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(limit + 3)
        node.port = listener.getsockname()[1]

        def stall():
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(limit + 3)
                if peer.recv(1):
                    received.set()
                    stop.wait(limit + 3)  # release even if the runtime loses its own deadline

        thread = threading.Thread(target=stall)
        thread.start()
        try:
            start = time.monotonic()
            with pytest.raises(TimeoutError, match="TLS operation timed out"):
                connect()
            elapsed = time.monotonic() - start
        finally:
            stop.set()
            thread.join()
    assert received.is_set() and limit <= elapsed < limit + 2
    assert not node.connected.is_set() and node.c.socket() is None
