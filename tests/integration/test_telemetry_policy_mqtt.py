"""F01 over Mosquitto, with signed rollouts on live full and resumed connections."""
from dataclasses import replace

import pytest

from harness import broker, plant, requires_broker, start, wait_for  # noqa: F401 (fixtures)
from pqgrid.errors import EnvelopeError
from pqgrid.fota.artifact import POLICY
from pqgrid.mqtt import topics
from pqgrid.policy import Rule, Tier
from pqgrid.wire import peek_tag

pytestmark = requires_broker
DID = b"der-0001"


@pytest.mark.parametrize("resumed", [False, True], ids=["full", "resumed"])
def test_live_signed_policy_controls_raw_telemetry(plant, resumed, monkeypatch):
    device = plant.add(DID, "der_ctrl")
    start(plant)
    if resumed:
        device.mq.connect()
        device.mq.establish()
        device.mq.disconnect()
        plant.restart_utility()
        plant.boot(device)

    mqtt_device = device.mq
    mqtt_device.connect()
    device_socket = mqtt_device.c.socket()
    utility_socket = plant.u.c.socket()
    for sock in (device_socket, utility_socket):
        assert sock.session_reused is resumed
        assert sock.get_group_name() == "X25519MLKEM768"

    handshake_topics = []
    publish = mqtt_device._publish

    def observe_publish(topic, payload):
        if topic == topics.hs_up(DID):
            handshake_topics.append(peek_tag(payload))
        return publish(topic, payload)

    with monkeypatch.context() as patch:
        patch.setattr(mqtt_device, "_publish", observe_publish)
        mqtt_device.establish()
    assert device.d.confirmed
    assert handshake_topics[0] == (b"RH" if resumed else b"CH")
    assert set(handshake_topics) == {handshake_topics[0], b"DF"}

    telemetry_topic = topics.telemetry(device.dclass, DID)
    mqtt_device.send_telemetry(b"before")
    assert wait_for(lambda: (DID, b"before") in plant.u.telemetry)

    def deliver_and_activate_at_utility(policy):
        artifact = plant.sign_policy(policy, device_class=device.dclass)
        staged_count = mqtt_device.fota_staged.count(POLICY)
        plant.u.publish_artifact(artifact)
        assert wait_for(lambda: mqtt_device.fota_staged.count(POLICY) > staged_count, 15), mqtt_device.errors
        assert plant.u.activate_policy(artifact.signed, artifact.payload, plant.station.anchors)

    strict = replace(plant.policy, version=2, rules=(*plant.policy.rules, Rule(telemetry_topic, Tier.ALERT)))
    deliver_and_activate_at_utility(strict)
    assert device.d.policy.version == 1
    # The device legitimately sends with its still-active policy while rollout is in progress.
    mqtt_device.send_telemetry(b"during-rollout")
    assert wait_for(lambda: any(r.startswith(telemetry_topic) and "requires TELEMETRY tier" in r
                                for r in plant.u.refused)), plant.u.refused
    assert (DID, b"during-rollout") not in plant.u.telemetry

    mqtt_device.housekeeping()
    assert device.d.policy.version == 2
    with pytest.raises(EnvelopeError, match="requires TELEMETRY tier"):
        mqtt_device.send_telemetry(b"after-strict-policy")

    deliver_and_activate_at_utility(replace(plant.policy, version=3))
    mqtt_device.housekeeping()
    assert device.d.policy.version == 3
    mqtt_device.send_telemetry(b"after-restoration")
    assert wait_for(lambda: (DID, b"after-restoration") in plant.u.telemetry)
    assert mqtt_device.c.socket() is device_socket and plant.u.c.socket() is utility_socket
    assert list(plant.u.telemetry) == [(DID, b"before"), (DID, b"after-restoration")]
    assert plant.u.internal_errors == mqtt_device.internal_errors == []
