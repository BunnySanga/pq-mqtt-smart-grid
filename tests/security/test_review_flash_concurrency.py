"""TLS post-handshake ticket capture must not race other device flash writers."""
import threading

import pytest

from pqgrid.persistence.device import DeviceFlash, T_OUTBOX
from pqgrid.persistence.flash import FlashSim
from pqgrid.persistence.tls_cache import FlashTLSCache


@pytest.mark.parametrize("other_operation", ["outbox", "compact"])
def test_tls_cache_write_serializes_with_outbox_and_compaction(monkeypatch, other_operation):
    flash = FlashSim()
    device_flash = DeviceFlash(flash, lambda: 100)
    cache = FlashTLSCache(device_flash)
    device_flash.store.put(T_OUTBOX, b"existing-alert", b"already promised")
    raw = b"current TLS resumption credential" * 30
    entered, release, other_started, other_done = (threading.Event() for _ in range(4))
    original = flash.program
    errors = []

    def paused_program(off, data):
        if threading.current_thread().name == "tls-capture" and not entered.is_set():
            # _append has read its target offset; a second writer here must wait.
            entered.set()
            if not release.wait(5):
                raise RuntimeError("test did not release TLS flash write")
        return original(off, data)

    monkeypatch.setattr(flash, "program", paused_program)

    def capture():
        try:
            cache.save(raw)
        except BaseException as exc:
            errors.append(exc)

    def other_write():
        other_started.set()
        try:
            if other_operation == "outbox":
                device_flash.store.put(T_OUTBOX, b"new-alert", b"must survive reconnect")
            else:
                device_flash.store.compact()
        except BaseException as exc:
            errors.append(exc)
        finally:
            other_done.set()

    tls = threading.Thread(target=capture, name="tls-capture")
    main = threading.Thread(target=other_write, name="device-main-loop")
    tls.start()
    try:
        assert entered.wait(5)
        main.start()
        assert other_started.wait(5)
        overlapped = other_done.wait(0.1)
    finally:
        release.set()
        tls.join(5)
        if main.ident is not None:
            main.join(5)
    assert not tls.is_alive() and not main.is_alive()
    assert not errors, errors
    assert not overlapped, "another flash mutation completed while TLS append was paused"
    recovered = DeviceFlash(flash, lambda: 100)
    assert recovered.store.get(T_OUTBOX, b"existing-alert") == b"already promised"
    if other_operation == "outbox":
        assert recovered.store.get(T_OUTBOX, b"new-alert") == b"must survive reconnect"
    assert FlashTLSCache(recovered).load() == raw
