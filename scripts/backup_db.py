#!/usr/bin/env python3
"""Back up and restore the FirmScope SQLite database. Standard library only.

    python scripts/backup_db.py backup  [--db PATH] [--dir DIR] [--keep N]
    python scripts/backup_db.py restore FILE [--db PATH]

A backup holds usernames, password hashes and all scan results. Keep it private and never commit
it. It is readable by the current user only, where the file system supports that.
Stop the server before a restore.
"""

from __future__ import annotations

import argparse
import datetime
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_DB = Path(os.getenv("FIRMWARE_DB_PATH", str(REPO / "data" / "scans.db")))
# Inside the workspace folder, which git and Docker builds ignore.
DEFAULT_DIR = Path(os.getenv("FIRMWARE_WORKSPACE_DIR", str(REPO / "workspace"))) / "backups"
PREFIX = "firmscope-"
# Nobody stays signed in across a restore: an older copy would revive sessions that were ended since.
SIGN_IN_TABLES = ("sessions", "devices", "tickets", "attempts")


class Problem(Exception):
    pass


def stamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S-%f")


def restrict(path: Path) -> None:
    """Owner-only access. Warns if that could not be set."""
    try:
        os.chmod(path, 0o600)
        if os.name == "nt":  # chmod only sets the read-only flag there
            user = f"{os.environ.get('USERDOMAIN', '.')}\\{os.environ['USERNAME']}"
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"], check=True, capture_output=True
            )
    except (OSError, KeyError, subprocess.CalledProcessError):
        print(f"Warning: could not restrict access to {path}", file=sys.stderr)


def new_private_file(path: Path) -> None:
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    restrict(path)


def check_integrity(conn: sqlite3.Connection) -> None:
    result = conn.execute("PRAGMA integrity_check").fetchone()[0]
    if result != "ok":
        raise Problem(f"integrity check failed: {result}")
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if not {"users", "scans", "findings"} <= tables:
        raise Problem("this is not a FirmScope database")


def open_readonly(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise Problem(f"no such file: {path}")
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=30)


def copy_to_new_file(source: sqlite3.Connection, target: Path) -> None:
    new_private_file(target)
    out = sqlite3.connect(target)
    try:
        source.backup(out)
    finally:
        out.close()


def backup(db: Path, folder: Path, keep: int) -> Path:
    if keep < 1:
        raise Problem("--keep must be at least 1")
    source = open_readonly(db)
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{PREFIX}{stamp()}.db"
    try:
        copy_to_new_file(source, target)
        copy = open_readonly(target)
        try:
            check_integrity(copy)
        finally:
            copy.close()
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    finally:
        source.close()
    # Names carry the time, so their order is the age. Old copies go only after a good new one.
    for old in sorted(folder.glob(f"{PREFIX}*.db"), reverse=True)[keep:]:
        old.unlink()
    return target


def unreadable(db: Path) -> bool:
    """True if SQLite cannot read the file at all. A locked file is not unreadable."""
    conn = sqlite3.connect(db, timeout=1)
    try:
        conn.execute("PRAGMA schema_version").fetchone()
        return False
    except sqlite3.OperationalError:
        return False  # the lock is reported by the restore itself
    except sqlite3.DatabaseError:
        return True
    finally:
        conn.close()


def restore(file: Path, db: Path) -> Path | None:
    """Returns where the previous database was saved, or None if there was none."""
    if db.exists() and file.exists() and os.path.samefile(file, db):
        raise Problem("the backup and the database are the same file")
    source = open_readonly(file)
    try:
        check_integrity(source)  # before anything is touched
        db.parent.mkdir(parents=True, exist_ok=True)
        previous = db.with_name(f"{db.stem}.pre-restore-{stamp()}{db.suffix}")
        saved = previous if db.exists() else None
        aside = saved is not None and unreadable(db)
        if aside:  # damaged: keep it as it is and put the backup in its place
            os.replace(db, previous)  # fails cleanly while another program has it open
            restrict(previous)
        if not db.exists():
            new_private_file(db)
        target = sqlite3.connect(db, timeout=1, isolation_level=None)
        try:
            # Keeps the lock until close, so nothing can write between the saved copy and the restore.
            target.execute("PRAGMA locking_mode = EXCLUSIVE")
            target.execute("BEGIN EXCLUSIVE")
            target.execute("COMMIT")
            if saved and not aside:
                copy_to_new_file(target, saved)
            source.backup(target)
            tables = {row[0] for row in target.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            for table in SIGN_IN_TABLES:
                if table in tables:
                    target.execute(f"DELETE FROM {table}")
            check_integrity(target)
        except sqlite3.OperationalError as error:
            if "locked" in str(error) or "busy" in str(error):
                raise Problem("the database is locked; stop the server and try again") from None
            raise
        finally:
            target.close()
        return saved
    finally:
        source.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Back up and restore the FirmScope database.")
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("backup")
    make.add_argument("--dir", type=Path, default=DEFAULT_DIR)
    make.add_argument("--keep", type=int, default=7)
    back = commands.add_parser("restore")
    back.add_argument("file", type=Path)
    for command in (make, back):
        command.add_argument("--db", type=Path, default=DEFAULT_DB)
    args = parser.parse_args(argv)
    try:
        if args.command == "backup":
            path = backup(args.db, args.dir, args.keep)
            print(f"Backup written and checked: {path}")
            print("It contains password hashes and scan results. Keep it private.")
        else:
            saved = restore(args.file, args.db)
            print(f"Restored {args.db} from {args.file}. All users have to sign in again.")
            if saved:
                print(f"The previous database is at {saved} (it also contains password hashes).")
    except (Problem, sqlite3.Error, OSError) as error:
        print(f"Failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
