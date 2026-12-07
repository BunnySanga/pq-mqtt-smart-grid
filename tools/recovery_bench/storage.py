"""Utility schema sizing with fixed-width, deliberately unusable synthetic rows."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from pqgrid.persistence.utility_db import UtilityDB
from pqgrid.policy import ResumeMode
from pqgrid.suite.hkem import PK_LEN

from .e2e import CASES, Fixture
from .evidence import collect

COUNTS = (1, 10, 100, 1_000, 10_000)


def sizes(db, prefix):
    def allocated(path):
        p = Path(path)
        return p.stat().st_size if p.exists() else 0

    return {f"{prefix}_db_bytes": allocated(db.path), f"{prefix}_wal_bytes": allocated(db.path + "-wal"),
            f"{prefix}_fence_bytes": allocated(db.fence_path)}


def run(args):
    with TemporaryDirectory() as directory:
        fixture = Fixture(Path(directory), ResumeMode.PSK_KEM)
        try:
            _, shape, _ = fixture.exchange(CASES["enrollment"][1])
        finally:
            fixture.close()
    record_bytes = shape["utility_credential_bytes"]
    if not record_bytes:
        raise RuntimeError("no real enrollment credential to establish record size")

    def trial(case, block, ident):
        count = int(case)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "fence").mkdir()
            db = UtilityDB(str(root / "utility.db"), fence_path=str(root / "fence" / "authority"))
            try:
                ids = [f"meter-{i:04d}".encode() for i in range(count)]
                with db.tx() as c:
                    c.executemany("INSERT INTO registry VALUES (?, 'smart_meter', zeroblob(?), 1, NULL, 0)",
                                  ((device_id, PK_LEN) for device_id in ids))
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                metrics = sizes(db, "registry_only")
                with db.tx() as c:
                    c.executemany("INSERT INTO pasr_credentials VALUES (?, ?, zeroblob(?))",
                                  ((device_id, b"\x00" + ident.to_bytes(16, "big"), record_bytes)
                                   for ident, device_id in enumerate(ids)))
                metrics.update(sizes(db, "with_credentials_before_checkpoint"))
                start = perf_counter_ns()
                busy, *_ = db.execute("PRAGMA wal_checkpoint(TRUNCATE)")[0]
                if busy:
                    raise RuntimeError("SQLite checkpoint remained busy")
                metrics["checkpoint_wall_ns"] = perf_counter_ns() - start
                metrics.update(sizes(db, "with_credentials_after_checkpoint"))
                metrics["credential_logical_payload_bytes"] = count * record_bytes
                metrics["credential_table_bytes"] = db.one(
                    "SELECT sum(pgsize) FROM dbstat WHERE name = 'pasr_credentials'")[0]
                metrics["credential_index_bytes"] = db.one(
                    "SELECT sum(pgsize) FROM dbstat WHERE name LIKE 'sqlite_autoindex_pasr_credentials_%'")[0]
                metrics["db_growth_bytes"] = (metrics["with_credentials_after_checkpoint_db_bytes"]
                                              - metrics["registry_only_db_bytes"])
                backup = root / "backup.db"
                db.backup_to(str(backup))
                metrics["backup_bytes"] = backup.stat().st_size
                metrics["devices"] = count
            finally:
                db.close()
        return "success", metrics, []

    return collect(args, tuple(map(str, COUNTS)), trial)
