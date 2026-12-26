"""scripts/backup_db.py against a real database: back up, change the data, restore, compare."""

from __future__ import annotations

import gc
import sqlite3
import subprocess
import sys
from pathlib import Path

from api.database import ScanDatabase
from engine.models import Finding

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "backup_db.py"


def run(*args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, text=True, timeout=60)


def snapshot(path: Path) -> dict[str, list[tuple]]:
    conn = sqlite3.connect(path)
    try:
        return {t: conn.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall() for t in ("users", "scans", "findings")}
    finally:
        conn.close()


def make_database(path: Path) -> ScanDatabase:
    db = ScanDatabase(path)
    user = db.accounts.create_user("alice", "scrypt$test-hash")
    db.create_scan("scan1", "router.bin", "0" * 64, 10, owner=user["id"])
    finding = Finding(
        module="secret_scanner", type="password", severity="high", title="Test", file="etc/passwd",
        evidence="masked", recommendation="Change it.",
    )
    db.replace_findings("scan1", [finding])
    assert db.accounts.create_session(user["id"], "scrypt$test-hash", "session-hash", 1.0)
    return db


def execute(path: Path, *statements: str) -> None:
    conn = sqlite3.connect(path)
    with conn:
        for statement in statements:
            conn.execute(statement)
    conn.close()


def test_backup_then_restore_brings_back_users_scans_and_findings(tmp_path: Path) -> None:
    path, folder = tmp_path / "scans.db", tmp_path / "backups"
    make_database(path)
    before = snapshot(path)
    assert all(before.values())

    result = run("backup", "--db", path, "--dir", folder)
    assert result.returncode == 0, result.stderr
    (copy,) = folder.glob("*.db")

    execute(path, "DELETE FROM findings", "DELETE FROM scans", "UPDATE users SET username = 'mallory'")
    changed = snapshot(path)

    result = run("restore", copy, "--db", path)
    assert result.returncode == 0, result.stderr
    assert snapshot(path) == before
    (saved,) = tmp_path.glob("scans.pre-restore-*.db")
    assert snapshot(saved) == changed
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    conn.close()


def test_only_the_newest_backups_are_kept(tmp_path: Path) -> None:
    path, folder = tmp_path / "scans.db", tmp_path / "backups"
    make_database(path)
    made = []
    for _ in range(3):
        assert run("backup", "--db", path, "--dir", folder, "--keep", 2).returncode == 0
        made.append(max(folder.glob("*.db")))
    assert sorted(folder.glob("*.db")) == made[1:]


def test_restore_refuses_a_damaged_file_and_a_locked_database(tmp_path: Path) -> None:
    path, folder = tmp_path / "scans.db", tmp_path / "backups"
    make_database(path)
    assert run("backup", "--db", path, "--dir", folder).returncode == 0
    (copy,) = folder.glob("*.db")
    before = snapshot(path)

    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not a database" * 100)
    assert run("restore", bad, "--db", path).returncode == 1

    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    result = run("restore", copy, "--db", path)
    holder.execute("ROLLBACK")
    holder.close()
    assert result.returncode == 1 and "locked" in result.stderr
    assert snapshot(path) == before
    assert not list(tmp_path.glob("*.pre-restore-*"))


def test_a_damaged_database_is_kept_aside_and_replaced(tmp_path: Path) -> None:
    path, folder = tmp_path / "scans.db", tmp_path / "backups"
    make_database(path)
    before = snapshot(path)
    assert run("backup", "--db", path, "--dir", folder).returncode == 0
    (copy,) = folder.glob("*.db")
    gc.collect()  # close this process's handles: Windows cannot rename an open file
    path.write_bytes(b"damaged" * 1000)

    result = run("restore", copy, "--db", path)
    assert result.returncode == 0, result.stderr
    assert snapshot(path) == before
    (saved,) = tmp_path.glob("scans.pre-restore-*.db")
    assert saved.read_bytes() == b"damaged" * 1000
