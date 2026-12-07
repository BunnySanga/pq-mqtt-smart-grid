"""The study's fixed protection tiers and required MQTT filters on the actual endpoints."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import paho.mqtt.client as mqtt
import pytest
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.reasoncodes import ReasonCode

from harness import broker, plant, requires_broker, wait_for
from pqgrid.e2e.envelopes import authenticate_alert
from pqgrid.errors import CommandError, EnvelopeError
from pqgrid.mqtt import topics
from pqgrid.mqtt.client import TransportError
from pqgrid.policy import Tier
from pqgrid.wire import peek_tag

pytestmark = requires_broker
DID = b"der-0001"
CLASS = "der_ctrl"


def change_tier(policy, pattern, tier):
    rules = tuple(replace(rule, tier=tier) if rule.pattern == pattern else rule for rule in policy.rules)
    assert rules != policy.rules
    return replace(policy, version=policy.version + 1, rules=rules)


def test_fixed_tiers_on_both_endpoints(plant, monkeypatch):
    dev = plant.add(DID, CLASS)
    plant.publish_acl()
    plant.u.start()
    dev.mq.connect()
    dev.mq.establish()
    telemetry, alert, control = (topic(CLASS, DID) for topic in (topics.telemetry, topics.alert, topics.control))
    group = topics.dr_event("f7", dev.d.profile.aead)
    for policy in (dev.d.policy, plant.node.endpoint.policy):
        assert [policy.tier(t) for t in (telemetry, alert, control, group)] == [
            Tier.TELEMETRY, Tier.ALERT, Tier.CONTROL, Tier.CONTROL]

    sent = []
    publish = dev.mq._publish

    def observe(topic, payload):
        sent.append((topic, payload))
        return publish(topic, payload)

    monkeypatch.setattr(dev.mq, "_publish", observe)
    dev.mq.send_telemetry(b"meter reading")
    assert wait_for(lambda: (DID, b"meter reading") in plant.u.telemetry)
    assert (telemetry, b"meter reading") in sent
    dev.mq.send_alert(b"STATUS", b"application alert")
    assert wait_for(lambda: (DID, b"application alert", False) in plant.u.alerts and not dev.outbox.queued())
    [envelope] = [payload for topic, payload in sent if topic == alert]
    assert peek_tag(envelope) == b"\x02" and envelope != b"application alert"
    receiver = plant.node.endpoint
    for tier in (Tier.TELEMETRY, Tier.CONTROL):
        with pytest.raises(EnvelopeError, match="ALERT tier"):
            authenticate_alert(change_tier(receiver.policy, "grid/+/+/alert", tier),
                               receiver.session_for(DID), alert, envelope)
    seq = plant.u.command(DID, b"test command", 60)
    assert wait_for(lambda: plant.node.commands.outcome(DID, seq) == b"OK")
    assert dev.applied == [b"test command"]

    for node, topic, log in ((plant.u, alert, plant.u.refused), (dev.mq, control, dev.mq.errors),
                             (dev.mq, group, dev.mq.errors), (plant.u, f"grid/{CLASS}/der-0001/debug", plant.u.refused)):
        before = len(log)
        node.c.on_message(node.c, None, SimpleNamespace(topic=topic, payload=b"plain application data"))
        assert len(log) == before + 1 and topic in log[-1]
    assert plant.u.alerts == [(DID, b"application alert", False)] and dev.applied == [b"test command"]
    assert not dev.mq.events and not dev.mq.internal_errors and not plant.u.internal_errors


@pytest.mark.parametrize("tier", [Tier.TELEMETRY, Tier.CONTROL])
def test_device_refuses_unsupported_alert_before_queueing(plant, tier):
    dev = plant.add(DID, CLASS)
    dev.d.install_policy(change_tier(dev.d.policy, "grid/+/+/alert", tier))
    with pytest.raises(EnvelopeError, match="ALERT tier"):
        dev.mq.send_alert(b"STATUS", b"offline alert")
    assert not dev.outbox.queued()


def test_pending_alert_survives_an_incompatible_tier_until_delivery_is_allowed(plant):
    dev = plant.add(DID, CLASS)
    aid = dev.mq.send_alert(b"STATUS", b"already queued")
    strict = change_tier(dev.d.policy, "grid/+/+/alert", Tier.CONTROL)
    dev.d.install_policy(strict)
    plant.node.endpoint.install_policy(strict)
    plant.publish_acl()
    plant.u.start()
    dev.mq.connect()
    dev.mq.establish()
    assert dev.d.confirmed and [item[1] for item in dev.outbox.queued()] == [aid]
    assert not plant.u.alerts
    restored = change_tier(strict, "grid/+/+/alert", Tier.ALERT)
    dev.d.install_policy(restored)
    plant.node.endpoint.install_policy(restored)
    dev.mq.establish()
    assert plant.u.alerts == [(DID, b"already queued", False)] and not dev.outbox.queued()


@pytest.mark.parametrize("tier", [Tier.TELEMETRY, Tier.ALERT])
def test_utility_refuses_unsupported_control_before_queueing(plant, tier):
    plant.add(DID, CLASS)
    endpoint = plant.node.endpoint
    endpoint.install_policy(change_tier(endpoint.policy, "grid/+/+/control", tier))
    with pytest.raises((EnvelopeError, CommandError), match="CONTROL tier"):
        plant.u.command(DID, b"test command", 60)
    assert not plant.node.commands.store.open_commands(DID)


def test_group_event_requires_control_tier_on_each_endpoint(plant):
    dev = plant.add(DID, CLASS)
    plant.publish_acl()
    plant.u.start()
    dev.mq.connect()
    dev.mq.establish()
    zones = plant.node.zones
    zones.create("f7")
    plant.u.join_zone("f7", DID)
    topic = topics.dr_event("f7", dev.d.profile.aead)
    assert wait_for(lambda: topic in dev.mq.subscribed)
    event = zones.publish("f7", b"test event", 60)[topic]
    weak = change_tier(dev.d.policy, "grid/dr/+/+/event", Tier.ALERT)
    dev.d.install_policy(weak)
    with pytest.raises(EnvelopeError, match="topic"):
        dev.proc.zones.open(topic, event)
    plant.node.endpoint.install_policy(weak)
    with pytest.raises(EnvelopeError, match="CONTROL tier"):
        plant.u.dr_event("f7", b"unsupported event", 60)
    assert [ev.event for ev in zones.zones["f7"].events] == [b"test event"]


@pytest.mark.parametrize("role", ["device", "utility"])
def test_reconnect_confirms_missing_filter_in_existing_session(plant, role):
    dev = plant.add(DID, CLASS)
    plant.publish_acl()
    plant.u.start()
    dev.mq.connect()
    dev.mq.establish()
    if role == "device":
        node, topic = dev.mq, topics.control(CLASS, DID)
        connect, disconnect = node.connect, node.disconnect
    else:
        node, topic = plant.u, "grid/+/+/telemetry"
        connect, disconnect = node.start, node.stop

    removed = Event()
    node.c.on_unsubscribe = lambda *args: removed.set()
    assert node.c.unsubscribe(topic)[0] == mqtt.MQTT_ERR_SUCCESS and removed.wait(3)
    disconnect()
    present, received, release = [], Event(), Event()
    on_connect, on_subscribe = node.c.on_connect, node.c.on_subscribe

    def connack(client, userdata, flags, reason, props):
        present.append(flags.session_present)
        on_connect(client, userdata, flags, reason, props)

    def suback(*args):
        received.set()
        if release.wait(5):
            on_subscribe(*args)

    node.c.on_connect, node.c.on_subscribe = connack, suback
    with ThreadPoolExecutor(max_workers=1) as executor:
        attempt = executor.submit(connect, timeout=4)
        try:
            assert received.wait(3) and present == [True]
            assert not node.connected.is_set() and not attempt.done()
        finally:
            release.set()
        attempt.result(timeout=3)
    assert node.connected.is_set()
    if role == "device":
        seq = plant.u.command(DID, b"after reconnect", 60)
        assert wait_for(lambda: plant.node.commands.outcome(DID, seq) == b"OK")
        assert dev.applied == [b"after reconnect"]
    else:
        dev.mq.send_telemetry(b"after reconnect")
        assert wait_for(lambda: (DID, b"after reconnect") in plant.u.telemetry)


@pytest.mark.parametrize("role", ["device", "utility"])
@pytest.mark.parametrize("outcome", ["granted", "incomplete", "refused", "qos-zero", "queue-failure",
                                    "disconnect", "timeout"])
def test_only_complete_current_qos1_grants_establish_readiness(plant, role, outcome, monkeypatch):
    dev = plant.add(DID, CLASS)
    if role == "device":
        node = dev.mq
        node._zones.add("f7")
        required = {topics.hs_down(DID), topics.control(CLASS, DID), topics.dr_event("f7", dev.d.profile.aead),
                    f"pqgrid/fota/{CLASS}/+/+/manifest/+"}
    else:
        node = plant.u
        required = set(topics.UTILITY_SUBSCRIPTIONS)
    requests, online = [], []
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "tools"))
    from recovery_bench.tls import observe_required_suback
    markers = []
    observe_required_suback(node, lambda: markers.append("ready"))

    def subscribe(filters):
        requests.append(filters)
        return (mqtt.MQTT_ERR_NO_CONN if outcome == "queue-failure" else mqtt.MQTT_ERR_SUCCESS), 41

    monkeypatch.setattr(node.c, "subscribe", subscribe)
    monkeypatch.setattr(node.c, "publish", lambda *args, **kw: online.append(args))
    node.c.on_connect(node.c, None, SimpleNamespace(session_present=True), ReasonCode(PacketTypes.CONNACK), None)
    assert len(requests) == 1 and {topic for topic, _ in requests[0]} == required
    assert not node.connected.is_set() and not online and not markers
    codes = [ReasonCode(PacketTypes.SUBACK, identifier=1)] * len(required)
    node.c.on_subscribe(node.c, None, 99, codes, None)
    assert not node.connected.is_set() and not markers
    if outcome == "incomplete":
        codes.pop()
    elif outcome in ("refused", "qos-zero"):
        codes[-1] = ReasonCode(PacketTypes.SUBACK, identifier=128 if outcome == "refused" else 0)
    elif outcome == "disconnect":
        node.c.on_disconnect(node.c, None, None, None, None)
    elif outcome == "timeout":
        with pytest.raises(TransportError, match="no required SUBACK"):
            node._subscriptions.wait(node.c, 0)
    node.c.on_subscribe(node.c, None, 41, codes, None)
    assert node.connected.is_set() == (outcome == "granted")
    node.c.on_subscribe(node.c, None, 41, codes, None)
    assert markers == (["ready"] if outcome == "granted" else [])
    if role == "device":
        assert bool(online) == (outcome == "granted")
    if outcome != "granted":
        with pytest.raises(TransportError):
            node._subscriptions.wait(node.c, 0)
