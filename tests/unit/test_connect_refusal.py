"""A TLS-authenticated broker may still refuse MQTT authorization."""
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.reasoncodes import ReasonCode

from pqgrid.mqtt.device_node import DeviceMqtt
from pqgrid.mqtt.utility_node import UtilityMqtt
from pqgrid.mqtt.client import ResumingClient


@pytest.mark.parametrize("owner,log", [(DeviceMqtt, "errors"), (UtilityMqtt, "refused")])
def test_refused_connect_never_sets_ready_or_sends_application_messages(owner, log):
    state = SimpleNamespace(connected=Event(), **{log: []})
    if owner is DeviceMqtt:
        state._zones, state.cls, state.did, state.fota = set(), "smart_meter", b"meter-0001", None
        state._subscribe = Mock()
    state.connected.set()  # also clear stale readiness from a previous connection
    client = Mock()
    owner._on_connect(state, client, None, SimpleNamespace(session_present=False),
                      ReasonCode(PacketTypes.CONNACK, "Not authorized"), None)
    assert not state.connected.is_set()
    client.subscribe.assert_not_called()
    client.publish.assert_not_called()
    if owner is DeviceMqtt:
        state._subscribe.assert_not_called()
    assert "CONNECT refused" in getattr(state, log)[0]


@pytest.mark.parametrize("stage", ["wrap", "handshake"])
def test_tls_setup_failure_closes_the_transport_immediately(stage):
    import ssl
    raw, context, wrapped = Mock(), Mock(), Mock()
    context.wrap_socket.return_value = wrapped
    if stage == "wrap":
        context.wrap_socket.side_effect = ssl.SSLError("cache or certificate setup failed")
    else:
        wrapped.do_handshake.side_effect = ssl.SSLError("peer verification failed")
    client = SimpleNamespace(_ssl_context=context, _host="localhost", _connect_timeout=5)
    with pytest.raises(ssl.SSLError):
        ResumingClient._ssl_wrap_socket(client, raw)
    raw.close.assert_called_once()
