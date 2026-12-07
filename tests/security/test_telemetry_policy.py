"""F01: both MQTT endpoints enforce the installed tier for the TLS-only telemetry path.

Exercise the real sender API and registered Paho receiver callback without a broker. Policies are installed
through the endpoint APIs after the signed-policy admission boundary; signing and TLS are not under test here.
"""
from dataclasses import replace
import ssl
from types import SimpleNamespace

import pytest

from conftest import RULES
from pqgrid.commands import CommandProcessor
from pqgrid.errors import EnvelopeError
from pqgrid.mqtt.device_node import DeviceMqtt
from pqgrid.mqtt.utility_node import UtilityMqtt
from pqgrid.persistence.utility_db import open_utility
from pqgrid.policy import Rule, Tier, decode_policy, encode_policy
from pqgrid.registry import DeviceRecord


DID = b"meter-0001"
TOPIC = "grid/smart_meter/meter-0001/telemetry"
PAYLOAD = b"display-only diagnostic"
STRICT_RULES = [
    (*RULES, Rule(TOPIC, Tier.ALERT)),
    (*RULES, Rule(TOPIC, Tier.CONTROL)),
    (*RULES, Rule("grid/#", Tier.ALERT)),
    tuple(rule for rule in RULES if rule.pattern != "grid/+/+/telemetry"),
]
RULE_IDS = ["tier-2", "tier-3", "stronger-overlapping-rule", "unmatched-default"]


@pytest.fixture
def pair(world, tmp_path, monkeypatch):
    device = world.device(DID, "smart_meter")
    node = open_utility(str(tmp_path / "utility.db"), world.policy, world.u_static, world.cmd_sk,
                        lambda: world.t)
    try:
        node.endpoint.registry.add(DeviceRecord(DID, device.dclass, device.static.pk))
        sender = DeviceMqtt(device, CommandProcessor(device, lambda command: None), None,
                            ssl.create_default_context(), "localhost", 1)
        receiver = UtilityMqtt(node, ssl.create_default_context(), "localhost", 1, clock=lambda: world.t)
        sent = []
        monkeypatch.setattr(sender, "_publish", lambda topic, payload: sent.append((topic, payload)))
        yield SimpleNamespace(device=device, node=node, sender=sender, receiver=receiver, sent=sent)
    finally:
        node.db.close()


def updated_policy(policy, rules):
    return decode_policy(encode_policy(replace(policy, version=policy.version + 1, rules=tuple(rules))))


def deliver(receiver, topic=TOPIC, payload=PAYLOAD):
    receiver.c.on_message(None, None, SimpleNamespace(topic=topic, payload=payload))


def test_explicit_tier_1_telemetry_still_sends_and_is_accepted_without_e2e(pair):
    assert pair.device.session is None
    pair.sender.send_telemetry(PAYLOAD)
    assert pair.sent == [(TOPIC, PAYLOAD)]
    deliver(pair.receiver, *pair.sent[0])
    assert pair.receiver.telemetry == [(DID, PAYLOAD)]
    assert pair.receiver.refused == pair.receiver.internal_errors == []


@pytest.mark.parametrize("rules", STRICT_RULES, ids=RULE_IDS)
def test_sender_never_publishes_raw_telemetry_when_its_policy_requires_more(pair, rules):
    pair.device.install_policy(updated_policy(pair.device.policy, rules))
    with pytest.raises(EnvelopeError, match="telemetry.*tier"):
        pair.sender.send_telemetry(PAYLOAD)
    assert pair.sent == []


@pytest.mark.parametrize("rules", STRICT_RULES, ids=RULE_IDS)
def test_receiver_refuses_raw_telemetry_even_when_sender_still_has_old_policy(pair, rules):
    pair.node.endpoint.install_policy(updated_policy(pair.node.endpoint.policy, rules))
    pair.sender.send_telemetry(PAYLOAD)  # The old-policy sender still permits Tier 1.
    assert pair.sent == [(TOPIC, PAYLOAD)]
    deliver(pair.receiver, *pair.sent[0])
    assert pair.receiver.telemetry == []
    assert len(pair.receiver.refused) == 1
    assert "telemetry" in pair.receiver.refused[0] and "tier" in pair.receiver.refused[0]
    assert pair.receiver.internal_errors == []


@pytest.mark.parametrize("case", ["unknown-device", "wrong-class", "revoked-device"])
def test_tier_1_does_not_bypass_existing_registry_checks(pair, case):
    topic = TOPIC
    if case == "unknown-device":
        topic = "grid/smart_meter/meter-0404/telemetry"
    elif case == "wrong-class":
        topic = "grid/der_ctrl/meter-0001/telemetry"
    else:
        pair.node.endpoint.revoke_device(DID)
    deliver(pair.receiver, topic)
    assert pair.receiver.telemetry == []
    assert len(pair.receiver.refused) == 1
    assert "unknown or revoked device" in pair.receiver.refused[0]
    assert pair.receiver.internal_errors == []


def test_each_message_uses_current_policy_without_recreating_mqtt_clients(pair):
    strict = updated_policy(pair.device.policy, STRICT_RULES[0])
    pair.device.install_policy(strict)
    pair.node.endpoint.install_policy(strict)
    with pytest.raises(EnvelopeError):
        pair.sender.send_telemetry(PAYLOAD)
    deliver(pair.receiver)
    assert pair.sent == pair.receiver.telemetry == []

    allowed = updated_policy(strict, RULES)
    pair.device.install_policy(allowed)
    pair.node.endpoint.install_policy(allowed)
    pair.sender.send_telemetry(PAYLOAD)
    deliver(pair.receiver, *pair.sent[0])
    assert pair.receiver.telemetry == [(DID, PAYLOAD)]
    assert pair.receiver.internal_errors == []
