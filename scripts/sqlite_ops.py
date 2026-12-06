#!/usr/bin/env python3
"""Safe online SQLite backup, integrity verification, and restore utility."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB = ROOT_DIR / "data" / "cloudsentinel.db"
DEFAULT_BACKUP_DIR = ROOT_DIR / "backups"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def backup_sqlite(db_path: Path, backup_dir: Path) -> Path:
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_copy = backup_dir / f"cloudsentinel_{ts}.db"
    gz_path = backup_dir / f"cloudsentinel_{ts}.db.gz"

    src = sqlite3.connect(str(db_path))
    dst = sqlite3.connect(str(raw_copy))
    try:
        with dst:
            src.backup(dst)
    finally:
        dst.close()
        src.close()

    with raw_copy.open("rb") as f_in, gzip.open(gz_path, "wb") as f_out:
        shutil.copyfileobj(f_in, f_out)
    raw_copy.unlink()

    digest = _sha256(gz_path)
    Path(f"{gz_path}.sha256").write_text(f"{digest}  {gz_path.name}\n", encoding="utf-8")
    print(f"Created SQLite backup: {gz_path} (sha256={digest})")
    return gz_path


def verify_backup(archive_path: Path) -> None:
    if not archive_path.is_file():
        raise FileNotFoundError(f"Backup archive not found: {archive_path}")
    sha_file = Path(f"{archive_path}.sha256")
    if sha_file.is_file():
        expected = sha_file.read_text(encoding="utf-8").split()[0]
        actual = _sha256(archive_path)
        if expected != actual:
            raise ValueError(f"Checksum mismatch for {archive_path}: expected {expected}, got {actual}")

    tmp_db = archive_path.with_suffix(".verify.tmp.db")
    try:
        with gzip.open(archive_path, "rb") as f_in, tmp_db.open("wb") as f_out:
            shutil.copyfileobj(f_in, f_out)
        conn = sqlite3.connect(str(tmp_db))
        try:
            res = conn.execute("PRAGMA integrity_check").fetchone()
            if not res or res[0] != "ok":
                raise RuntimeError(f"SQLite integrity check failed: {res}")
        finally:
            conn.close()
    finally:
        if tmp_db.exists():
            tmp_db.unlink()
    print(f"Backup verified cleanly: {archive_path} (PRAGMA integrity_check=ok)")


def restore_backup(archive_path: Path, db_path: Path) -> None:
    verify_backup(archive_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{db_path}{suffix}")
        if sidecar.exists():
            sidecar.unlink()
    tmp_db = db_path.with_suffix(".restore.tmp.db")
    with gzip.open(archive_path, "rb") as f_in, tmp_db.open("wb") as f_out:
        shutil.copyfileobj(f_in, f_out)
    tmp_db.replace(db_path)
    print(f"Restored SQLite database cleanly to: {db_path}")


def main() -> int:
    parser = argparse.ArgumentParser(description="CloudSentinel SQLite hot backup/verify/restore")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bak = sub.add_parser("backup", help="Create compressed online SQLite backup")
    p_bak.add_argument("--db", type=Path, default=DEFAULT_DB)
    p_bak.add_argument("--out-dir", type=Path, default=DEFAULT_BACKUP_DIR)

    p_ver = sub.add_parser("verify", help="Verify backup archive checksum & integrity")
    p_ver.add_argument("archive", type=Path)

    p_res = sub.add_parser("restore", help="Verify and restore SQLite backup archive")
    p_res.add_argument("archive", type=Path)
    p_res.add_argument("--db", type=Path, default=DEFAULT_DB)

    args = parser.parse_args()
    if args.cmd == "backup":
        backup_sqlite(args.db, args.out_dir)
    elif args.cmd == "verify":
        verify_backup(args.archive)
    elif args.cmd == "restore":
        restore_backup(args.archive, args.db)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
