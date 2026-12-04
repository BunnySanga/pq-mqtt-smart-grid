"""The fence must survive independently of restored database snapshots."""
import sqlite3
import pytest
from pqgrid.persistence.utility_db import UtilityDB, SqlRegistry
from pqgrid.registry import DeviceRecord
from pqgrid.suite.hkem import HybridKeyPair


def test_stale_backup_cannot_resurrect_revoked_registry(tmp_path):
    path, fence, backup = map(str, (tmp_path / "u.db", tmp_path / "external.fence", tmp_path / "old.db"))
    db = UtilityDB(path, fence_path=fence)
    reg = SqlRegistry(db)
    reg.add(DeviceRecord(b"der-0001", "der_ctrl", HybridKeyPair.generate().pk))
    db.backup_to(backup)
    reg.revoke(b"der-0001")
    db.close()
    with pytest.raises(RuntimeError, match="generation mismatch"):
        UtilityDB(backup, fence_path=fence)


def test_missing_fence_is_not_recreated_for_existing_authority(tmp_path):
    path = str(tmp_path / "u.db")
    db = UtilityDB(path)
    db.close()
    (tmp_path / "u.db.fence").unlink()
    with pytest.raises(RuntimeError, match="fence missing"):
        UtilityDB(path)


def test_failure_between_fence_and_commit_stops_further_service(tmp_path, monkeypatch):
    path = str(tmp_path / "u.db")
    db = UtilityDB(path)
    original = db._write_fence
    def cut(value):
        original(value)
        raise OSError("simulated power loss after external fence fsync")
    monkeypatch.setattr(db, "_write_fence", cut)
    with pytest.raises(OSError):
        db.execute("INSERT INTO zones VALUES ('zone-a')")
    with pytest.raises(RuntimeError, match="generation mismatch"):
        db.execute("SELECT * FROM zones")
    db.close()
    with pytest.raises(RuntimeError, match="generation mismatch"):
        UtilityDB(path)


def test_ordinary_transaction_abort_does_not_poison_database(tmp_path):
    db = UtilityDB(str(tmp_path / "u.db"))
    with pytest.raises(ValueError):
        with db.tx() as c:
            c.execute("INSERT INTO zones VALUES ('zone-a')")
            raise ValueError("validation failed before commit")
    assert db.execute("SELECT * FROM zones") == []
    db.check_fence()
