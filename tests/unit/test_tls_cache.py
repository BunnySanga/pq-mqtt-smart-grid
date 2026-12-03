"""TLS cache durability: never return mixed fragments after a power cut."""
import os
import pytest
from pqgrid.persistence.device import DeviceFlash
from pqgrid.persistence.flash import FlashSim, PowerLoss
from pqgrid.persistence.tls_cache import FlashTLSCache


def test_tls_cache_power_loss_at_every_program_step():
    old, new = os.urandom(1300), os.urandom(1600)
    base = FlashSim()
    FlashTLSCache(DeviceFlash(base, lambda: 100)).save(old)
    probe = base.clone()
    cache = FlashTLSCache(DeviceFlash(probe, lambda: 100))
    before = probe.ticks
    cache.save(new)
    operations = probe.ticks - before
    for cut in range(operations):
        flash = base.clone()
        cache = FlashTLSCache(DeviceFlash(flash, lambda: 100))
        flash.fail_after = cut
        with pytest.raises(PowerLoss):
            cache.save(new)
        flash.fail_after = None
        recovered = FlashTLSCache(DeviceFlash(flash, lambda: 100)).load()
        assert recovered in (None, old, new)
    assert FlashTLSCache(DeviceFlash(probe, lambda: 100)).load() == new


def test_tls_cache_capacity_and_secret_record_types():
    flash = DeviceFlash(FlashSim(), lambda: 100)
    cache = FlashTLSCache(flash)
    with pytest.raises(ValueError):
        cache.save(b"x" * 1601)
    assert {9, 10} <= flash.store.secret_types
