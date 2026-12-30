"""Gate 2 Challenger adversarial, concurrency, boundary, and rollback regression tests.

Strictly isolated to tmp_path / isolated_env; never touches E:\\PCActivityAudit or live daemon.
"""
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
from pathlib import Path
import sqlite3
import threading
import time

from PIL import Image
import psutil
import pytest
import pywintypes
import win32con
import win32crypt
import win32file

import auth
import collector
import config
import db as db_mod
import ipc
import migration
import security_acl
import vault_crypto

STRONG_MASTER = "ChallengerMasterKey!2026"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _close_audit_loggers() -> None:
    lg = logging.getLogger("audit")
    for h in list(lg.handlers):
        try:
            h.close()
        except Exception:
            pass
        lg.removeHandler(h)


def _raw_pipe_send(pipe_name: str, payload: bytes, read_resp: bool = True, timeout_ms: int = 1500) -> bytes:
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    while True:
        try:
            h = win32file.CreateFile(
                pipe_name,
                win32con.GENERIC_READ | win32con.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                win32file.FILE_FLAG_OVERLAPPED,
                None,
            )
            break
        except pywintypes.error as exc:
            if exc.winerror == ipc.ERROR_PIPE_BUSY and time.monotonic() < deadline:
                time.sleep(0.01)
                continue
            raise
    try:
        if payload:
            ipc._overlapped_write_all(h, payload, timeout_ms)
        if read_resp:
            return ipc._overlapped_read_line(h, timeout_ms)
        return b""
    finally:
        win32file.CloseHandle(h)


def test_probe1_pin_pv2_tamper_and_downgrade_with_db(isolated_env: Path):
    """Probe 1 (with AuditDB present): tampering fails/version or downgrading/truncating cache forces Master Key."""
    adb = db_mod.AuditDB(isolated_env / "audit.db")
    adb.close()

    vault = auth.TwoTierVaultAuth(isolated_env)
    ok, _, priv = vault.setup_vault(STRONG_MASTER, "2580")
    assert ok and priv is not None

    for _ in range(3):
        ok, _, _, wiped = vault.login_with_pin("0000")
        assert not ok and not wiped

    meta = json.loads(vault.pin_meta_path.read_text(encoding="utf-8"))
    meta["fails"] = 0
    meta.pop("version", None)
    meta.pop("fails_mac", None)
    vault.pin_meta_path.write_text(json.dumps(meta), encoding="utf-8")

    ok4, _, _, wiped4 = vault.login_with_pin("0000")
    assert not ok4 and not wiped4
    ok5, _, _, wiped5 = vault.login_with_pin("0000")
    assert not ok5 and wiped5
    assert not vault.is_pin_armed()

    # Re-arm and attempt v1 DPAPI downgrade + deleted version
    ok_m, _, priv_m, wait = vault.login_with_master(STRONG_MASTER, new_pin="2580")
    assert ok_m and priv_m == priv and wait == 0

    _, inner_v2 = win32crypt.CryptUnprotectData(vault.pin_cache_path.read_bytes(), None, None, None, 0)
    assert inner_v2[:3] == b"PV2"
    v1_dpapi = win32crypt.CryptProtectData(inner_v2[4:], "PCActivityAuditVaultPIN", None, None, None, 0)
    vault.pin_cache_path.write_bytes(v1_dpapi)

    meta2 = json.loads(vault.pin_meta_path.read_text(encoding="utf-8"))
    meta2["fails"] = 0
    meta2.pop("version", None)
    vault.pin_meta_path.write_text(json.dumps(meta2), encoding="utf-8")

    ok_dg, _, priv_dg, wiped_dg = vault.login_with_pin("2580")
    assert not ok_dg and wiped_dg and priv_dg is None
    assert not vault.pin_cache_path.exists()

    # Re-arm and test truncated/corrupted cache
    ok_m2, _, _, _ = vault.login_with_master(STRONG_MASTER, new_pin="2580")
    assert ok_m2
    orig = vault.pin_cache_path.read_bytes()
    vault.pin_cache_path.write_bytes(orig[:32])
    ok_tr, _, _, wiped_tr = vault.login_with_pin("2580")
    assert not ok_tr and wiped_tr and not vault.pin_cache_path.exists()


def test_probe1b_pin_pv2_downgrade_refused_without_audit_db(isolated_env: Path):
    """Edge-case regression: v1 DPAPI downgrade + deleted version must be refused even if audit.db is absent/deleted."""
    vault = auth.TwoTierVaultAuth(isolated_env)
    ok, _, _ = vault.setup_vault(STRONG_MASTER, "2580")
    assert ok

    _, inner_v2 = win32crypt.CryptUnprotectData(vault.pin_cache_path.read_bytes(), None, None, None, 0)
    v1_dpapi = win32crypt.CryptProtectData(inner_v2[4:], "PCActivityAuditVaultPIN", None, None, None, 0)
    vault.pin_cache_path.write_bytes(v1_dpapi)

    meta = json.loads(vault.pin_meta_path.read_text(encoding="utf-8"))
    meta.pop("version", None)
    vault.pin_meta_path.write_text(json.dumps(meta), encoding="utf-8")

    ok_dg, _, priv_dg, wiped_dg = vault.login_with_pin("2580")
    assert not ok_dg and wiped_dg and priv_dg is None


def test_probe2_master_lockout_persists_across_restart_with_db(isolated_env: Path):
    """Probe 2 (with AuditDB present): 5 wrong Master Keys persist lockout across fresh TwoTierVaultAuth instances."""
    adb = db_mod.AuditDB(isolated_env / "audit.db")
    adb.close()

    v1 = auth.TwoTierVaultAuth(isolated_env)
    ok, _, _ = v1.setup_vault(STRONG_MASTER, "2580")
    assert ok

    for _ in range(4):
        ok_w, _, _, wait = v1.login_with_master("WrongMasterKey_XXXX")
        assert not ok_w and wait == 0
    ok_5, _, _, wait5 = v1.login_with_master("WrongMasterKey_XXXX")
    assert not ok_5 and wait5 > 0
    assert float(v1._get_db_meta("master_locked_until", "0")) > time.time()

    v2 = auth.TwoTierVaultAuth(isolated_env)
    ok_r, _, priv_r, wait_r = v2.login_with_master(STRONG_MASTER)
    assert not ok_r and wait_r > 0 and priv_r is None


def test_probe2b_master_lockout_persists_without_preexisting_audit_db(isolated_env: Path):
    """Edge-case regression: Master Key lockout must persist across restarts even if AuditDB was not pre-created."""
    v1 = auth.TwoTierVaultAuth(isolated_env)
    ok, _, _ = v1.setup_vault(STRONG_MASTER, "2580")
    assert ok

    for _ in range(5):
        v1.login_with_master("WrongMasterKey_XXXX")

    v2 = auth.TwoTierVaultAuth(isolated_env)
    ok_r, _, priv_r, wait_r = v2.login_with_master(STRONG_MASTER)
    assert not ok_r and wait_r > 0 and priv_r is None


def test_probe3_named_pipe_concurrent_stress_and_malformed_frames(isolated_env: Path):
    """Probe 3: ControlPipeServer survives concurrent valid bursts + malformed/oversized/partial-EOF frames."""
    daemon = collector.ActivityAuditDaemon()
    srv = ipc.ControlPipeServer(daemon._handle_ipc_command, pipe_name=str(config.PIPE_NAME), timeout_ms=1000)
    srv.start()
    errors: list[str] = []
    ok_pings: list[tuple[int, int]] = []

    try:
        def good_worker(idx: int) -> None:
            client = ipc.ControlPipeClient(pipe_name=str(config.PIPE_NAME), timeout_ms=3000)
            for j in range(10):
                try:
                    resp = client.send_command("ping")
                    assert resp.get("ok") is True
                    ok_pings.append((idx, j))
                except Exception as exc:
                    errors.append(f"good({idx},{j}): {exc}")

        def bad_worker(idx: int) -> None:
            try:
                r1 = _raw_pipe_send(str(config.PIPE_NAME), b"{not_json!!\n")
                assert json.loads(r1.decode("utf-8")).get("ok") is False
            except Exception as exc:
                errors.append(f"bad_json({idx}): {exc}")
            try:
                r2 = _raw_pipe_send(str(config.PIPE_NAME), b"[1, 2, 3]\n")
                assert json.loads(r2.decode("utf-8")).get("ok") is False
            except Exception as exc:
                errors.append(f"bad_nondict({idx}): {exc}")
            try:
                big = b'{"cmd":"ping","pad":"' + (b"A" * 70000) + b'"}\n'
                r3 = _raw_pipe_send(str(config.PIPE_NAME), big)
                if r3:
                    assert json.loads(r3.decode("utf-8")).get("ok") is False
            except Exception:
                pass
            try:
                _raw_pipe_send(str(config.PIPE_NAME), b'{"cmd": "pi', read_resp=False)
            except Exception:
                pass
            try:
                _raw_pipe_send(str(config.PIPE_NAME), b"", read_resp=False)
            except Exception:
                pass

        threads = [threading.Thread(target=good_worker, args=(i,)) for i in range(8)]
        threads += [threading.Thread(target=bad_worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20.0)
            assert not t.is_alive()

        assert errors == []
        assert len(ok_pings) == 80
        final = ipc.ControlPipeClient(pipe_name=str(config.PIPE_NAME), timeout_ms=2000).send_command("ping")
        assert final.get("ok") is True
    finally:
        srv.stop()
        daemon.db.close()
        _close_audit_loggers()


def test_probe3b_pipe_rejects_oversized_padded_frame_over_64kb(isolated_env: Path):
    """Edge-case regression: >64 KB frame whose first 64 KB is valid JSON must be rejected, not silently truncated."""
    daemon = collector.ActivityAuditDaemon()
    srv = ipc.ControlPipeServer(daemon._handle_ipc_command, pipe_name=str(config.PIPE_NAME), timeout_ms=1000)
    srv.start()
    try:
        sneaky = b'{"cmd":"ping"}' + (b" " * 65522) + b"GARBAGE_PAST_64K\n"
        assert len(sneaky) > ipc.MAX_FRAME_BYTES
        try:
            resp_raw = _raw_pipe_send(str(config.PIPE_NAME), sneaky)
        except Exception:
            # Server closing/breaking the pipe on oversized input is acceptable
            return
        if resp_raw:
            parsed = json.loads(resp_raw.decode("utf-8"))
            assert parsed.get("ok") is False, f"Oversized >64KB frame was silently accepted: {parsed}"
    finally:
        srv.stop()
        daemon.db.close()
        _close_audit_loggers()


def test_probe4_concurrent_wal_and_purge_all_race(isolated_env: Path):
    """Probe 4: Concurrent writers/readers + purge_all_data() completes VACUUM cleanly with zero lock errors."""
    daemon = collector.ActivityAuditDaemon()
    now = time.time()
    for i in range(400):
        daemon.db.insert_event(now - i, "2026-12-30", "test", "EV", f"summary {i} " + ("x" * 200), severity="info")
    size_before = (isolated_env / "audit.db").stat().st_size

    stop = threading.Event()
    write_errs: list[str] = []
    read_errs: list[str] = []

    def writer() -> None:
        idx = 0
        while not stop.is_set():
            try:
                if not daemon._purge_pause_event.is_set():
                    daemon.db.insert_event(time.time(), "2026-12-30", "test", "W_EV", f"w{idx}", severity="info")
                    daemon._poll_window_and_state()
                idx += 1
            except Exception as exc:
                write_errs.append(repr(exc))
            time.sleep(0.005)

    def reader() -> None:
        while not stop.is_set():
            conn = None
            try:
                conn = db_mod.open_readonly_db(isolated_env / "audit.db")
                conn.execute("SELECT COUNT(*) FROM events").fetchone()
                conn.execute("SELECT COUNT(*) FROM window_spans").fetchone()
            except Exception as exc:
                read_errs.append(repr(exc))
            finally:
                if conn is not None:
                    conn.close()
            time.sleep(0.003)

    workers = [threading.Thread(target=writer, daemon=True) for _ in range(2)]
    workers += [threading.Thread(target=reader, daemon=True) for _ in range(4)]
    for t in workers:
        t.start()

    try:
        time.sleep(0.15)
        daemon.purge_all_data()
        size_after = (isolated_env / "audit.db").stat().st_size
        freelist = daemon.db.query_one("PRAGMA freelist_count")
        time.sleep(0.08)
    finally:
        stop.set()
        for t in workers:
            t.join(timeout=3.0)
        daemon.db.close()
        _close_audit_loggers()

    assert write_errs == []
    assert read_errs == []
    assert size_after < size_before
    assert freelist is not None and freelist["freelist_count"] == 0


def test_probe5_migration_and_readonly_wal_shm_rollback(tmp_path: Path):
    """Probe 5: Backup/verify never mutates active WAL/SHM; rollback restores bit-for-bit even with +R set."""
    vdir = tmp_path / "vault"
    mirror_log = tmp_path / "mirror" / "audit_mirror.log"
    backup_dir = tmp_path / "backup"
    vdir.mkdir(parents=True, exist_ok=True)
    mirror_log.parent.mkdir(parents=True, exist_ok=True)

    va = auth.TwoTierVaultAuth(vdir)
    ok, _, priv_raw = va.setup_vault(STRONG_MASTER, "2580")
    assert ok and priv_raw is not None

    # Downgrade PIN to v1
    _, inner_v2 = win32crypt.CryptUnprotectData(va.pin_cache_path.read_bytes(), None, None, None, 0)
    v1_dpapi = win32crypt.CryptProtectData(inner_v2[4:], "PCActivityAuditVaultPIN", None, None, None, 0)
    va.pin_cache_path.write_bytes(v1_dpapi)
    meta = json.loads(va.pin_meta_path.read_text(encoding="utf-8"))
    meta["version"] = 1
    va.pin_meta_path.write_text(json.dumps(meta), encoding="utf-8")

    # Seed .jenc
    pub = vault_crypto.load_public_key(vdir / "vault_pub.key")
    img = Image.new("RGB", (32, 32), (10, 20, 30))
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    jenc_bytes = vault_crypto.encrypt_frame_bytes(buf.getvalue(), pub)
    jenc_path = vdir / "frames" / "2026-12-29" / "10" / "100000_000.jenc"
    jenc_path.parent.mkdir(parents=True, exist_ok=True)
    jenc_path.write_bytes(jenc_bytes)

    # Synthetic v1 DB with active uncheckpointed -wal and -shm
    db_path = vdir / "audit.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        PRAGMA auto_vacuum = NONE;
        PRAGMA user_version = 0;
        PRAGMA journal_mode = WAL;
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
    conn.execute("PRAGMA wal_autocheckpoint = 0;")
    conn.execute("INSERT INTO events(ts, day, category, event_type, severity, summary) VALUES (1.0, '2026-12-29', 'security', 'EV1', 'alert', 'uncheckpointed')")
    conn.execute(
        "INSERT INTO frames(ts, day, hour, rel_path, size_bytes, width, height) VALUES (1.0, '2026-12-29', '10', '2026-12-29/10/100000_000.jenc', ?, 32, 32)",
        (len(jenc_bytes),),
    )
    conn.commit()
    wal_path = Path(f"{db_path}-wal")
    shm_path = Path(f"{db_path}-shm")
    assert wal_path.is_file() and wal_path.stat().st_size > 0
    assert shm_path.is_file()

    mirror_log.write_text('{"ts": 1.0, "type": "EV1"}\n', encoding="utf-8")

    pre = {
        "db": _sha256_file(db_path),
        "wal": _sha256_file(wal_path),
        "shm": _sha256_file(shm_path),
        "pub": _sha256_file(vdir / "vault_pub.key"),
        "master": _sha256_file(vdir / "vault_master.json"),
        "pin_meta": _sha256_file(vdir / "vault_pin.json"),
        "pin_cache": _sha256_file(vdir / "vault_pin_cache.bin"),
        "jenc": _sha256_file(jenc_path),
        "mirror": _sha256_file(mirror_log),
    }

    try:
        manifest = migration.create_verified_backup(vdir, backup_dir, mirror_log=mirror_log, make_readonly=True)
        assert _sha256_file(db_path) == pre["db"]
        assert _sha256_file(wal_path) == pre["wal"]
        assert _sha256_file(shm_path) == pre["shm"]
    finally:
        conn.close()

    bak_db = backup_dir / "audit.db"
    bak_wal = backup_dir / "audit.db-wal"
    bak_shm = backup_dir / "audit.db-shm"
    assert _sha256_file(bak_db) == pre["db"]
    assert _sha256_file(bak_wal) == pre["wal"]
    assert _sha256_file(bak_shm) == pre["shm"]

    ok_vb, msg_vb = migration.verify_backup(backup_dir)
    assert ok_vb, msg_vb
    assert _sha256_file(bak_db) == pre["db"]
    assert _sha256_file(bak_wal) == pre["wal"]
    assert _sha256_file(bak_shm) == pre["shm"]
    assert manifest["table_counts"]["events"] == 1

    # Corrupt destination and apply +R attributes, then rollback
    db_path.write_bytes(b"BROKEN_MIGRATION")
    (vdir / "vault_master.json").write_text("{}", encoding="utf-8")
    mirror_log.write_text("WIPED", encoding="utf-8")
    security_acl.set_readonly_recursive(vdir, True)
    security_acl.set_readonly_attr(mirror_log, True)

    rb = migration.rollback_from_backup(backup_dir, vdir, mirror_log=mirror_log)
    assert rb["ok"] is True
    assert _sha256_file(db_path) == pre["db"]
    assert _sha256_file(wal_path) == pre["wal"]
    assert _sha256_file(shm_path) == pre["shm"]
    assert _sha256_file(vdir / "vault_pub.key") == pre["pub"]
    assert _sha256_file(vdir / "vault_master.json") == pre["master"]
    assert _sha256_file(vdir / "vault_pin.json") == pre["pin_meta"]
    assert _sha256_file(vdir / "vault_pin_cache.bin") == pre["pin_cache"]
    assert _sha256_file(jenc_path) == pre["jenc"]
    assert _sha256_file(mirror_log) == pre["mirror"]

    # Complete v1->v2 migration and verify PIN PV2 upgrade + unlock
    mres = migration.migrate_schema(db_path)
    assert mres["ok"] is True and mres["pin_upgraded"] is True
    ok_ver, msg_ver = migration.verify_migrated_db(db_path, min_counts=manifest["table_counts"])
    assert ok_ver, msg_ver
    ok_pin, _, priv_after, _ = auth.TwoTierVaultAuth(vdir).login_with_pin("2580")
    assert ok_pin and priv_after == priv_raw


def test_probe6_zero_sockets_and_zero_plaintext_jpg(isolated_env: Path, monkeypatch: pytest.MonkeyPatch):
    """Probe 6: Daemon without vault_pub.key & offscreen GUI open 0 TCP/UDP sockets and write 0 .jpg/.jenc."""
    assert not (isolated_env / "vault_pub.key").exists()
    monkeypatch.setattr(collector.ImageGrab, "grab", lambda all_screens=True: Image.new("RGB", (64, 64), (10, 20, 30)))

    daemon = collector.ActivityAuditDaemon()
    t = threading.Thread(target=daemon.run, daemon=True)
    t.start()
    try:
        time.sleep(0.8)
        daemon.request_frame("unlock")
        daemon._maybe_capture_frame(time.time(), "2026-12-30")
        ok_cam, _, _ = daemon.camera.capture_sync("manual_test", manual=True)
        assert not ok_cam
        assert psutil.Process(os.getpid()).net_connections(kind="all") == []
        assert list(isolated_env.rglob("*.jpg")) == []
        assert list(isolated_env.rglob("*.jpeg")) == []
        assert list(isolated_env.rglob("*.jenc")) == []
    finally:
        daemon.stop_event.set()
        t.join(timeout=5.0)
        _close_audit_loggers()

    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6 import QtWidgets
    import gui_app

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    win = gui_app.create_main_window()
    win.show()
    for _ in range(10):
        app.processEvents()
        time.sleep(0.01)
    assert psutil.Process(os.getpid()).net_connections(kind="all") == []
    win.close()
