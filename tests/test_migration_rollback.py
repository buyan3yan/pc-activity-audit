"""Black-box tests for v1 -> v2 schema migration and automatic failure rollback."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from PIL import Image
import pytest

import auth
import vault_crypto

STRONG_MASTER = "MigrationMasterKey!2026"


def _sha256_tree(root: Path) -> dict[str, str]:
    out = {}
    for fp in sorted(root.rglob("*")):
        if fp.is_file():
            rel = str(fp.relative_to(root))
            out[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
    return out


def _build_v1_vault(vault_dir: Path, mirror_log: Path) -> tuple[bytes, bytes]:
    vault_dir.mkdir(parents=True, exist_ok=True)
    v = auth.TwoTierVaultAuth(vault_dir)
    ok, _, priv_raw = v.setup_vault(STRONG_MASTER, "2580")
    assert ok and priv_raw is not None

    pub_raw = (vault_dir / "vault_pub.key").read_bytes()
    pub_key = X25519PublicKey.from_public_bytes(pub_raw)

    img = Image.new("RGB", (64, 48), (50, 90, 140))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    jenc = vault_crypto.encrypt_frame_bytes(buf.getvalue(), pub_key)

    rel_frame = "2026-12-29/14/140000_000.jenc"
    fp = vault_dir / "frames" / rel_frame
    fp.parent.mkdir(parents=True, exist_ok=True)
    fp.write_bytes(jenc)

    # Create v1 SQLite DB explicitly with user_version=0 and auto_vacuum=0
    db_path = vault_dir / "audit.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        PRAGMA journal_mode = WAL;
        PRAGMA auto_vacuum = NONE;
        PRAGMA user_version = 0;
        CREATE TABLE window_spans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            start_ts REAL NOT NULL, end_ts REAL NOT NULL, day TEXT NOT NULL,
            exe_name TEXT NOT NULL, exe_path TEXT NOT NULL, window_title TEXT NOT NULL,
            is_idle INTEGER NOT NULL DEFAULT 0, is_locked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL, day TEXT NOT NULL, category TEXT NOT NULL,
            event_type TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'info',
            summary TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE frames (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL, day TEXT NOT NULL, hour TEXT NOT NULL,
            rel_path TEXT NOT NULL UNIQUE, size_bytes INTEGER NOT NULL,
            width INTEGER NOT NULL, height INTEGER NOT NULL,
            exe_name TEXT NOT NULL DEFAULT '', window_title TEXT NOT NULL DEFAULT '',
            trigger TEXT NOT NULL DEFAULT 'change'
        );
        CREATE TABLE camera_photos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL, day TEXT NOT NULL, rel_path TEXT NOT NULL UNIQUE,
            size_bytes INTEGER NOT NULL, width INTEGER NOT NULL, height INTEGER NOT NULL,
            trigger TEXT NOT NULL, summary TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """
    )
    conn.execute(
        "INSERT INTO window_spans(start_ts, end_ts, day, exe_name, exe_path, window_title) VALUES (1.0, 2.0, '2026-12-29', 'app.exe', 'C:\\app.exe', 'Win')"
    )
    conn.execute(
        "INSERT INTO events(ts, day, category, event_type, severity, summary) VALUES (1.5, '2026-12-29', 'security', 'SEC_TEST', 'alert', 'Alert')"
    )
    conn.execute(
        "INSERT INTO frames(ts, day, hour, rel_path, size_bytes, width, height) VALUES (1.5, '2026-12-29', '14', ?, ?, 64, 48)",
        (rel_frame, len(jenc)),
    )
    conn.execute("INSERT INTO meta(key, value) VALUES ('legacy_key', 'legacy_val')")
    conn.commit()
    conn.close()

    mirror_log.parent.mkdir(parents=True, exist_ok=True)
    mirror_log.write_text('{"ts": 1.5, "type": "SEC_TEST", "sev": "alert"}\n', encoding="utf-8")
    return priv_raw, buf.getvalue()


def test_v1_to_v2_migration_lossless_and_rollback(tmp_path: Path):
    migration = pytest.importorskip("migration")

    vault_dir = tmp_path / "vault"
    mirror_log = tmp_path / "mirror" / "audit_mirror.log"
    backup_dir = tmp_path / "vault_backup"
    priv_raw, orig_jpg = _build_v1_vault(vault_dir, mirror_log)

    pre_hashes = _sha256_tree(vault_dir)

    # 1. Test backup + lossless migration
    if hasattr(migration, "create_readonly_backup"):
        migration.create_readonly_backup(vault_dir, backup_dir, mirror_log=mirror_log)
        assert backup_dir.is_dir()

    migrate_fn = getattr(migration, "migrate_schema", None) or getattr(migration, "migrate_vault", None)
    assert migrate_fn is not None, "migration module must expose migrate_schema"
    migrate_fn(vault_dir / "audit.db")

    conn = sqlite3.connect(str(vault_dir / "audit.db"))
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] >= 2
        assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 2  # INCREMENTAL
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("SELECT COUNT(*) FROM window_spans").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM frames").fetchone()[0] == 1
        assert conn.execute("SELECT value FROM meta WHERE key='legacy_key'").fetchone()[0] == "legacy_val"
    finally:
        conn.close()

    # Existing vault keys and .jenc remain readable
    v2 = auth.TwoTierVaultAuth(vault_dir)
    ok, _, unlocked_priv, _ = v2.login_with_pin("2580")
    assert ok and unlocked_priv == priv_raw
    jenc_blob = (vault_dir / "frames/2026-12-29/14/140000_000.jenc").read_bytes()
    assert vault_crypto.decrypt_frame_bytes(jenc_blob, unlocked_priv) == orig_jpg

    # 2. Test rollback from backup on simulated corruption/failure
    if hasattr(migration, "restore_from_backup"):
        # Simulate failed migration corrupting DB
        (vault_dir / "audit.db").write_bytes(b"CORRUPTED")
        migration.restore_from_backup(backup_dir, vault_dir, mirror_log=mirror_log)
        post_restore_hashes = _sha256_tree(vault_dir)
        for rel, digest in pre_hashes.items():
            if not rel.endswith(("-wal", "-shm")):
                assert post_restore_hashes.get(rel) == digest
