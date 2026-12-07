"""Application ACK boundaries for the SQLite utility and the device flash outbox."""
from contextlib import closing, contextmanager
import multiprocessing
import os
from pathlib import Path
import sqlite3
import ssl
from types import SimpleNamespace

import pytest

from conftest import make_policy, replace_class
from test_restart import D1, Plant
from pqgrid.e2e.envelopes import verify_alert_ack
from pqgrid.mqtt import topics
from pqgrid.mqtt.device_node import DeviceMqtt
from pqgrid.mqtt.utility_node import UtilityMqtt
from pqgrid.policy import ResumeMode
from pqgrid.wire import peek_tag


@pytest.fixture
def plant(tmp_path):
    p = Plant(tmp_path)
    yield p
    p.node.db.close()


def published_rows(p):
    # An independent connection at the instant _publish is called can only see committed rows.
    with closing(sqlite3.connect(p.path)) as reader:
        return reader.execute("SELECT device_id, alert_id, payload FROM alert_inbox ORDER BY rowid").fetchall()


def capture_utility(p, monkeypatch):
    utility = UtilityMqtt(p.node, ssl.create_default_context(), "localhost", 1, clock=lambda: p.t)
    replies = []
    monkeypatch.setattr(utility, "_publish", lambda did, topic, packet: replies.append((packet, published_rows(p))))

    def deliver(topic, packet):
        utility.c.on_message(None, None, SimpleNamespace(topic=topic, payload=packet))

    return utility, replies, deliver


def device_transport(dev, monkeypatch):
    outbox = dev.df.outbox(topics.alert(dev.dclass, dev.did), dev.d.profile.outbox_cap)
    mq = DeviceMqtt(dev.d, dev.proc, outbox, ssl.create_default_context(), "localhost", 1)
    packets = []
    monkeypatch.setattr(mq, "_publish", lambda topic, packet: packets.append((topic, packet)))
    return mq, packets


def bundle(p, dev, sent, resume):
    if resume:
        dev.d.on_resume_server(p.u.on_resume_hello(dev.did, dev.d.resume_hello()))
    else:
        dev.d.on_server_hello(p.u.on_client_hello(dev.did, dev.d.client_hello()))
    return topics.hs_up(dev.did), dev.d.finished(sent)


def _exit_immediately_after_ack(directory, mode):
    p = Plant(directory)
    dev = p.device(D1, "der_ctrl")
    if mode != "full":
        p.full(dev)
    topic, aid, payload = topics.alert(dev.dclass, D1), b"i" * 16, b"must survive"
    outbox = dev.df.outbox(topic, dev.d.profile.outbox_cap)
    outbox.add(aid, payload)
    sent = outbox.queued()
    if mode == "live":
        _, ack, _ = p.u.open_alert(topic, dev.d.seal_alert(topic, aid, payload))
        assert verify_alert_ack(dev.d.session, ack) == 1
        outbox.ack(aid)
    else:
        _, acked = (p.full if mode == "full" else p.resume)(dev, sent)
        outbox.ack_seqs(sent, acked)
    assert outbox.queued() == []
    os._exit(73)  # No utility shutdown, SQLite close or explicit WAL checkpoint.


@pytest.mark.parametrize("mode", ["live", "full", "resume"])
def test_abrupt_process_exit_after_verified_ack(tmp_path, mode):
    writer = multiprocessing.get_context("spawn").Process(target=_exit_immediately_after_ack, args=(tmp_path, mode))
    writer.start()
    try:
        writer.join(20)
        assert writer.exitcode == 73
    finally:
        if writer.is_alive():
            writer.kill()
            writer.join()
    with closing(sqlite3.connect(tmp_path / "utility.db")) as reader:
        assert reader.execute("SELECT device_id, alert_id, payload FROM alert_inbox").fetchall() == [
            (D1, b"i" * 16, b"must survive")]


def test_live_ack_survives_restart_and_only_matches_the_committed_content(plant, monkeypatch):
    p = plant
    dev = p.device(D1, "der_ctrl")
    p.full(dev)
    mq, packets = device_transport(dev, monkeypatch)
    utility, replies, deliver = capture_utility(p, monkeypatch)
    aid = mq.send_alert(b"TAMPER", b"open")
    expected = [(D1, aid, b"open")]
    live = packets.pop()
    deliver(*live)
    assert len(replies) == 1 and replies[0][1] == expected
    assert mq.outbox.queued()                           # simulate loss of the first application ACK
    deliver(*live)
    assert replies[1] == replies[0] and utility.alerts[-1] == (D1, b"open", True)
    mq._on_control(topics.control(dev.dclass, dev.did), replies[1][0])
    assert mq.outbox.queued() == []
    p.restart()
    assert p.node.db.alert_payload(D1, aid) == b"open"

    p.resume(dev)
    utility, replies, deliver = capture_utility(p, monkeypatch)
    topic = live[0]
    deliver(topic, dev.d.seal_alert(topic, aid, b"open"))
    assert verify_alert_ack(dev.d.session, replies[0][0]) == 1 and replies[0][1] == expected
    deliver(topic, dev.d.seal_alert(topic, aid, b"different"))
    assert len(replies) == 1 and utility.refused and published_rows(p) == expected


def test_stable_id_is_per_device_and_an_old_uncommitted_alert_is_not_acknowledged(plant, monkeypatch):
    p = plant
    utility, replies, deliver = capture_utility(p, monkeypatch)
    aid = b"s" * 16
    for did in (D1, b"der-0002"):
        dev = p.device(did, "der_ctrl")
        p.full(dev)
        topic = topics.alert(dev.dclass, did)
        late = dev.d.seal_alert(topic, b"x" * 16, b"delayed")
        deliver(topic, dev.d.seal_alert(topic, aid, did))
        assert verify_alert_ack(dev.d.session, replies[-1][0]) == 2
        count = len(replies)
        deliver(topic, late)
        assert len(replies) == count and utility.refused and p.node.db.alert_payload(did, b"x" * 16) is None
    p.restart()
    assert published_rows(p) == [(D1, aid, D1), (b"der-0002", aid, b"der-0002")]


@pytest.mark.parametrize("mode,tag", [("full", b"NT"), ("resume", b"NT"), ("full-no-resumption", b"FIN")])
def test_bundle_commits_before_final_and_survives_restart(plant, monkeypatch, mode, tag):
    p = plant
    if mode == "full-no-resumption":
        p.policy = make_policy(p.u.static.pk, p.policy.utility_cmd_pk,
                               classes=replace_class(p.policy, "der_ctrl", resume=ResumeMode.NONE))
        p.u.install_policy(p.policy)
    dev = p.device(D1, "der_ctrl")
    if mode == "resume":
        p.full(dev)
        dev.boot()
    mq, _ = device_transport(dev, monkeypatch)
    aid = mq.send_alert(b"TAMPER", b"queued")
    sent = mq.outbox.queued()
    wire = bundle(p, dev, sent, mode == "resume")
    utility, replies, deliver = capture_utility(p, monkeypatch)
    deliver(*wire)
    deliver(*wire)                                     # identical DF after loss of NT/FIN
    assert len(replies) == 2 and replies[1] == replies[0]
    final, rows = replies[1]
    assert peek_tag(final) == tag and rows == [(D1, aid, b"queued")]
    assert utility.alerts == [(D1, b"queued", False)] and mq.outbox.queued() == sent
    mq.outbox.ack_seqs(sent, dev.d.on_final(final))
    assert mq.outbox.queued() == []
    p.restart()
    assert published_rows(p) == rows


@pytest.mark.parametrize("resume", [False, True], ids=["full", "resume"])
@pytest.mark.parametrize("fail_commit", [False, True], ids=["commit", "rollback"])
def test_bundled_rotation_marker_follows_commit(plant, monkeypatch, resume, fail_commit):
    # The benchmark entry point normally puts tools/ on the import path.
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "tools"))
    from recovery_bench.combined import observe_utility_rotations

    p = plant
    dev = p.device(D1, "der_ctrl")
    if resume:
        p.full(dev)
    aid, payload = b"a" * 16, b"queued"
    _, df = bundle(p, dev, [(topics.alert(dev.dclass, D1), aid, payload)], resume)
    marks = []
    with closing(sqlite3.connect(p.path)) as reader:
        def committed_rows():
            alert = reader.execute("SELECT payload FROM alert_inbox WHERE device_id=? AND alert_id=?",
                                   (D1, aid)).fetchone()
            credential = reader.execute("SELECT handle FROM pasr_credentials WHERE device_id=?", (D1,)).fetchone()
            return alert, credential

        observe_utility_rotations(p.u, lambda event: marks.append((event, committed_rows())))
        if fail_commit:
            before = committed_rows()

            def deny_commit(action, operation, *unused):
                if action == sqlite3.SQLITE_TRANSACTION and operation == "COMMIT":
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            p.node.db.c.set_authorizer(deny_commit)
            with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
                p.u.on_finished(D1, df)
            assert not p.node.db.c.in_transaction and committed_rows() == before
            assert marks == []
        else:
            result = p.u.on_finished(D1, df)
            assert p.u.on_finished(D1, df).replayed
            assert marks == [("utility_rotation_durable", ((payload,), (result.session.credential_handle,)))]


@pytest.mark.parametrize("mode", ["live", "full", "resume"])
def test_write_failure_sends_no_ack_and_identical_retry_recovers(plant, monkeypatch, mode):
    p = plant
    dev = p.device(D1, "der_ctrl")
    if mode != "full":
        p.full(dev)
    mq, packets = device_transport(dev, monkeypatch)
    topic = topics.alert(dev.dclass, dev.did)
    if mode == "live":
        mq.send_alert(b"TAMPER", b"B")
        wire = packets.pop()
    else:
        if mode == "resume":
            parent = dev.d.ticket.blob
        mq.outbox.add(b"a" * 16, b"A")
        mq.outbox.add(b"b" * 16, b"B")
        wire = bundle(p, dev, mq.outbox.queued(), mode == "resume")
    sent = mq.outbox.queued()
    expected = [(D1, aid, payload) for _, aid, payload in sent]
    utility, replies, deliver = capture_utility(p, monkeypatch)
    db = p.node.db
    db.execute("CREATE TEMP TRIGGER fail_b BEFORE INSERT ON alert_inbox WHEN NEW.payload=X'42' "
               "BEGIN SELECT RAISE(ABORT, 'injected inbox write failure'); END")
    deliver(*wire)
    assert replies == [] and utility.alerts == [] and published_rows(p) == []
    assert utility.internal_errors[-1][1] == "IntegrityError"
    assert dev.df.outbox(topic, dev.d.profile.outbox_cap).queued() == sent
    if mode == "resume":
        assert p.node.tickets.store.get(parent) is not None
    db.execute("DROP TRIGGER fail_b")
    deliver(*wire)
    assert len(replies) == 1 and replies[0][1] == expected
    if mode == "live":
        mq._on_control(topics.control(dev.dclass, dev.did), replies[0][0])
    else:
        mq.outbox.ack_seqs(sent, dev.d.on_final(replies[0][0]))
    assert mq.outbox.queued() == []


def test_refused_resumption_rolls_back_staged_alert(plant, monkeypatch):
    p = plant
    dev = p.device(D1, "der_ctrl")
    p.full(dev)
    p.t = dev.d.ticket.expires_at - 1
    mq, _ = device_transport(dev, monkeypatch)
    mq.outbox.add(b"a" * 16, b"queued")
    sent = mq.outbox.queued()
    wire = bundle(p, dev, sent, True)
    p.t += 1                                           # authority expires between RS and DF
    utility, replies, deliver = capture_utility(p, monkeypatch)
    deliver(*wire)
    assert utility.refused and not replies and published_rows(p) == [] and mq.outbox.queued() == sent
    res, acked = p.full(dev, sent)
    assert res.alerts == [(b"a" * 16, b"queued", False)] and acked == [1]
    mq.outbox.ack_seqs(sent, acked)
    assert mq.outbox.queued() == [] and published_rows(p) == [(D1, b"a" * 16, b"queued")]


@pytest.mark.parametrize("mode", ["live", "resume"])
def test_unknown_commit_outcome_recovers_from_both_endpoints_storage(plant, monkeypatch, mode):
    p = plant
    dev = p.device(D1, "der_ctrl")
    p.full(dev)
    mq, packets = device_transport(dev, monkeypatch)
    aid = mq.send_alert(b"TAMPER", b"retained")
    sent = mq.outbox.queued()
    wire = packets.pop() if mode == "live" else bundle(p, dev, sent, True)
    utility, replies, deliver = capture_utility(p, monkeypatch)
    db, transaction = p.node.db, p.node.db.tx

    @contextmanager
    def lose_commit_result(**kwargs):
        outer = not db.c.in_transaction
        with transaction(**kwargs) as c:
            yield c
        if outer:
            raise OSError("commit result unavailable to the receiver")

    with monkeypatch.context() as fault:
        fault.setattr(db, "tx", lose_commit_result)
        deliver(*wire)
    assert not replies and not utility.alerts and utility.internal_errors[-1][1] == "OSError"
    assert published_rows(p) == [(D1, aid, b"retained")] and mq.outbox.queued() == sent
    p.restart()
    dev.boot()
    mq, _ = device_transport(dev, monkeypatch)
    assert mq.outbox.queued() == sent
    res, acked = p.full(dev, sent)
    assert res.alerts == [(aid, b"retained", True)] and acked == [1]
    mq.outbox.ack_seqs(sent, acked)
    assert mq.outbox.queued() == [] and published_rows(p) == [(D1, aid, b"retained")]
