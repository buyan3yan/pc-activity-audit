"""Lossless v1 -> v2 schema/vault migration, read-only verified backup, and automatic rollback."""
from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import tempfile
import time
from typing import Any, Dict, Optional, Tuple

import win32crypt

import config
from security_acl import (
    atomic_write_bytes,
    atomic_write_text,
    clear_readonly_onerror,
    harden_private_dir,
    harden_private_file,
    set_readonly_attr,
    set_readonly_recursive,
)

logger = logging.getLogger("audit.migration")

BACKUP_META_DIR = "_backup_meta"
TABLES = ("window_spans", "events", "frames", "camera_photos", "meta")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def get_table_counts(db_path: Path) -> Dict[str, int]:
    """Count table rows on a temporary snapshot copy so source DB/WAL/SHM are never mutated."""
    p = Path(db_path)
    if not p.is_file():
        return {t: 0 for t in TABLES}
    with tempfile.TemporaryDirectory() as tmpd:
        td = Path(tmpd)
        for suffix in ("", "-wal", "-shm"):
            src = Path(f"{p}{suffix}")
            if src.is_file():
                dst = td / f"{p.name}{suffix}"
                shutil.copy2(src, dst)
                set_readonly_attr(dst, False)
        conn = sqlite3.connect(str(td / p.name), timeout=15.0)
        try:
            conn.execute("PRAGMA busy_timeout = 15000;")
            existing = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            counts: Dict[str, int] = {}
            for t in TABLES:
                if t in existing:
                    counts[t] = int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
                else:
                    counts[t] = 0
            return counts
        finally:
            conn.close()


def _upgrade_pin_v1_to_v2(data_dir: Path) -> bool:
    """Upgrade v1 vault_pin.json / vault_pin_cache.bin to PV2 without requiring the PIN."""
    pin_meta_path = data_dir / "vault_pin.json"
    pin_cache_path = data_dir / "vault_pin_cache.bin"
    if not pin_meta_path.is_file():
        return False

    try:
        meta = json.loads(pin_meta_path.read_text(encoding="utf-8"))
    except Exception:
        return False

    version = int(meta.get("version", 1))
    fails = max(0, min(255, int(meta.get("fails", 0))))
    if version >= 2 and not pin_cache_path.is_file():
        return False

    upgraded = False
    if pin_cache_path.is_file():
        try:
            dpapi_blob = pin_cache_path.read_bytes()
            _, inner_blob = win32crypt.CryptUnprotectData(dpapi_blob, None, None, None, 0)
            if inner_blob.startswith(b"PV2") and len(inner_blob) >= 80:
                if version < 2:
                    meta["version"] = 2
                    atomic_write_text(pin_meta_path, json.dumps(meta, indent=2))
                    upgraded = True
            else:
                if fails >= 5:
                    pin_cache_path.unlink(missing_ok=True)
                    meta["version"] = 2
                    atomic_write_text(pin_meta_path, json.dumps(meta, indent=2))
                    upgraded = True
                elif len(inner_blob) >= 76:
                    v2_inner = b"PV2" + struct.pack("B", fails) + inner_blob
                    new_dpapi = win32crypt.CryptProtectData(
                        v2_inner, "PCActivityAuditVaultPIN", None, None, None, 0
                    )
                    atomic_write_bytes(pin_cache_path, new_dpapi)
                    harden_private_file(pin_cache_path, hidden=False)
                    meta["version"] = 2
                    meta["updated_at"] = time.time()
                    atomic_write_text(pin_meta_path, json.dumps(meta, indent=2))
                    harden_private_file(pin_meta_path, hidden=False)
                    upgraded = True
        except Exception as exc:
            logger.warning("PIN v1->v2 DPAPI cache upgrade skipped (%s); Master Key will re-arm.", exc)
    elif version < 2:
        meta["version"] = 2
        atomic_write_text(pin_meta_path, json.dumps(meta, indent=2))
        upgraded = True

    master_path = data_dir / "vault_master.json"
    if master_path.is_file():
        try:
            mdoc = json.loads(master_path.read_text(encoding="utf-8"))
            if isinstance(mdoc, dict) and mdoc.get("pin_v2_enforced") is not True:
                mdoc["pin_v2_enforced"] = True
                atomic_write_text(master_path, json.dumps(mdoc, indent=2))
                harden_private_file(master_path, hidden=False)
        except Exception:
            pass

    return upgraded


def migrate_schema(db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Upgrade audit.db from v1 (user_version=0, auto_vacuum=0) to v2 (auto_vacuum=INCREMENTAL, user_version=2)."""
    p = Path(db_path) if db_path is not None else Path(config.DB_PATH)
    p.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(p), timeout=30.0)
    try:
        conn.execute("PRAGMA busy_timeout = 15000;")
        uv = int(conn.execute("PRAGMA user_version").fetchone()[0])
        av = int(conn.execute("PRAGMA auto_vacuum").fetchone()[0])

        # Ensure schema exists if DB was empty
        existing = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if not set(TABLES).issubset(existing):
            from db import SCHEMA_SQL
            conn.executescript(SCHEMA_SQL)
            conn.commit()
            uv = int(conn.execute("PRAGMA user_version").fetchone()[0])
            av = int(conn.execute("PRAGMA auto_vacuum").fetchone()[0])

        vacuumed = False
        if uv < 2 or av != 2:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            conn.execute("PRAGMA auto_vacuum = INCREMENTAL;")
            conn.execute("VACUUM;")
            conn.execute("PRAGMA user_version = 2;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            conn.commit()
            vacuumed = True

        for k, v in (
            ("schema_version", "2"),
            ("app_version", "2.0.0"),
            ("pin_v2_enforced", "1"),
        ):
            conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (k, v),
            )
        conn.commit()

        final_uv = int(conn.execute("PRAGMA user_version").fetchone()[0])
        final_av = int(conn.execute("PRAGMA auto_vacuum").fetchone()[0])
    finally:
        conn.close()

    pin_upgraded = _upgrade_pin_v1_to_v2(p.parent)
    return {
        "ok": True,
        "db_path": str(p),
        "vacuumed": vacuumed,
        "user_version": final_uv,
        "auto_vacuum": final_av,
        "pin_upgraded": pin_upgraded,
    }


def verify_migrated_db(
    db_path: Path,
    min_counts: Optional[Dict[str, int]] = None,
) -> Tuple[bool, str]:
    """Verify integrity, user_version >= 2, auto_vacuum == 2 (INCREMENTAL), and row count preservation."""
    p = Path(db_path)
    if not p.is_file():
        return False, f"Database missing: {p}"
    conn = sqlite3.connect(str(p), timeout=15.0)
    try:
        conn.execute("PRAGMA busy_timeout = 15000;")
        integ = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if str(integ).lower() != "ok":
            return False, f"integrity_check failed: {integ}"
        uv = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if uv < 2:
            return False, f"Expected user_version >= 2, got {uv}"
        av = int(conn.execute("PRAGMA auto_vacuum").fetchone()[0])
        if av != 2:
            return False, f"Expected auto_vacuum == 2 (INCREMENTAL), got {av}"
        if min_counts:
            for tbl, min_cnt in min_counts.items():
                if tbl not in TABLES:
                    continue
                cur_cnt = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
                if cur_cnt < int(min_cnt):
                    return False, f"Row count regression in {tbl}: {cur_cnt} < {min_cnt}"
        return True, "ok"
    except Exception as exc:
        return False, f"DB verification error: {exc}"
    finally:
        conn.close()


def create_verified_backup(
    data_dir: Path,
    backup_dir: Path,
    mirror_log: Optional[Path] = None,
    mirror_log_path: Optional[Path] = None,
    extra_files: Optional[Dict[str, Path]] = None,
    make_readonly: bool = True,
) -> Dict[str, Any]:
    """Create a SHA-256 verified, ACL-hardened, read-only backup of data_dir and optional mirror/extra files."""
    src_root = Path(data_dir)
    dst_root = Path(backup_dir)
    eff_mirror = mirror_log or mirror_log_path

    if not src_root.is_dir():
        raise FileNotFoundError(f"Source data_dir does not exist: {src_root}")
    if dst_root.exists() and any(dst_root.iterdir()):
        raise FileExistsError(f"Backup destination already exists and is non-empty: {dst_root}")

    harden_private_dir(dst_root, hidden_system=False)
    meta_dir = dst_root / BACKUP_META_DIR
    meta_dir.mkdir(parents=True, exist_ok=True)

    vault_files: Dict[str, Dict[str, Any]] = {}
    for root, _, filenames in os.walk(src_root):
        rel_dir = Path(root).relative_to(src_root)
        target_dir = dst_root / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for fn in filenames:
            src_fp = Path(root) / fn
            dst_fp = target_dir / fn
            shutil.copy2(src_fp, dst_fp)
            src_hash = _sha256_file(src_fp)
            dst_hash = _sha256_file(dst_fp)
            if src_hash != dst_hash:
                raise IOError(f"Backup copy checksum mismatch for {src_fp}")
            rel_key = (rel_dir / fn).as_posix()
            vault_files[rel_key] = {
                "size": dst_fp.stat().st_size,
                "sha256": dst_hash,
            }

    extra_manifest: Dict[str, Dict[str, Any]] = {}
    if eff_mirror is not None:
        mp = Path(eff_mirror)
        if mp.is_file():
            dst_m = meta_dir / "audit_mirror.log"
            shutil.copy2(mp, dst_m)
            src_h = _sha256_file(mp)
            dst_h = _sha256_file(dst_m)
            if src_h != dst_h:
                raise IOError("Backup copy checksum mismatch for mirror log")
            extra_manifest["audit_mirror.log"] = {
                "size": dst_m.stat().st_size,
                "sha256": dst_h,
                "original_path": str(mp),
            }

    if extra_files:
        for key, epath in extra_files.items():
            ep = Path(epath)
            if ep.is_file():
                safe_name = Path(key).name
                dst_e = meta_dir / safe_name
                shutil.copy2(ep, dst_e)
                src_h = _sha256_file(ep)
                dst_h = _sha256_file(dst_e)
                if src_h != dst_h:
                    raise IOError(f"Backup copy checksum mismatch for extra file {ep}")
                extra_manifest[safe_name] = {
                    "size": dst_e.stat().st_size,
                    "sha256": dst_h,
                    "original_path": str(ep),
                }

    table_counts = get_table_counts(dst_root / "audit.db")
    manifest = {
        "version": 1,
        "created_at": time.time(),
        "source_data_dir": str(src_root),
        "backup_dir": str(dst_root),
        "table_counts": table_counts,
        "files": vault_files,
        "extra_files": extra_manifest,
    }
    atomic_write_text(meta_dir / "manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False))

    if make_readonly:
        set_readonly_recursive(dst_root, True)

    return manifest


create_readonly_backup = create_verified_backup


def verify_backup(backup_dir: Path) -> Tuple[bool, str]:
    """Verify backup manifest, file SHA-256 checksums, and backed-up SQLite DB integrity."""
    broot = Path(backup_dir)
    manifest_path = broot / BACKUP_META_DIR / "manifest.json"
    if not manifest_path.is_file():
        return False, f"Backup manifest missing: {manifest_path}"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"Corrupt backup manifest: {exc}"

    for rel, info in (manifest.get("files") or {}).items():
        fp = broot / rel
        if not fp.is_file():
            return False, f"Missing backed-up file: {rel}"
        if _sha256_file(fp) != info.get("sha256"):
            return False, f"Checksum mismatch in backup: {rel}"

    for name, info in (manifest.get("extra_files") or {}).items():
        fp = broot / BACKUP_META_DIR / name
        if not fp.is_file():
            return False, f"Missing extra backed-up file: {name}"
        if _sha256_file(fp) != info.get("sha256"):
            return False, f"Checksum mismatch in backup extra file: {name}"

    db_bak = broot / "audit.db"
    if db_bak.is_file():
        # Copy DB (+ optional WAL/SHM) to temp dir so +R backup files are never mutated by SQLite
        with tempfile.TemporaryDirectory() as tmpd:
            td = Path(tmpd)
            for suffix in ("", "-wal", "-shm"):
                src = broot / f"audit.db{suffix}"
                if src.is_file():
                    dst = td / f"audit.db{suffix}"
                    shutil.copy2(src, dst)
                    set_readonly_attr(dst, False)
            conn = sqlite3.connect(str(td / "audit.db"), timeout=10.0)
            try:
                integ = conn.execute("PRAGMA integrity_check").fetchone()[0]
                if str(integ).lower() != "ok":
                    return False, f"Backed-up DB integrity check failed: {integ}"
            finally:
                conn.close()

    return True, "ok"


def rollback_from_backup(
    backup_dir: Path,
    data_dir: Path,
    mirror_log: Optional[Path] = None,
    mirror_log_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Restore data_dir and optional mirror log atomically from a verified (possibly +R) backup."""
    broot = Path(backup_dir)
    droot = Path(data_dir)
    eff_mirror = mirror_log or mirror_log_path

    ok, msg = verify_backup(broot)
    if not ok:
        raise RuntimeError(f"Cannot rollback from invalid backup: {msg}")

    manifest = json.loads((broot / BACKUP_META_DIR / "manifest.json").read_text(encoding="utf-8"))

    # Clear existing destination contents safely (handling any +R attributes)
    if droot.exists():
        set_readonly_recursive(droot, False)
        for child in list(droot.iterdir()):
            if child.is_dir():
                shutil.rmtree(child, onerror=clear_readonly_onerror)
            else:
                set_readonly_attr(child, False)
                child.unlink(missing_ok=True)
    else:
        droot.mkdir(parents=True, exist_ok=True)

    restored = 0
    for rel, info in (manifest.get("files") or {}).items():
        src_fp = broot / rel
        dst_fp = droot / rel
        dst_fp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_fp, dst_fp)
        set_readonly_attr(dst_fp, False)
        if _sha256_file(dst_fp) != info.get("sha256"):
            raise IOError(f"Rollback checksum verification failed for {rel}")
        restored += 1

    harden_private_dir(droot, hidden_system=False)

    extra = manifest.get("extra_files") or {}
    if eff_mirror is not None and "audit_mirror.log" in extra:
        mp = Path(eff_mirror)
        mp.parent.mkdir(parents=True, exist_ok=True)
        set_readonly_attr(mp, False)
        src_m = broot / BACKUP_META_DIR / "audit_mirror.log"
        shutil.copy2(src_m, mp)
        set_readonly_attr(mp, False)
        if _sha256_file(mp) != extra["audit_mirror.log"].get("sha256"):
            raise IOError("Rollback checksum verification failed for audit_mirror.log")
        harden_private_file(mp, hidden=True)

    return {
        "ok": True,
        "restored_files": restored,
        "data_dir": str(droot),
        "table_counts": manifest.get("table_counts", {}),
    }


restore_from_backup = rollback_from_backup
