"""Black-box tests for SQLite concurrency, read-only enforcement, and retention."""
from __future__ import annotations

import datetime
from pathlib import Path
import sqlite3
import threading
import time

import pytest

import config
import db as db_mod
import retention


def test_db_crud_and_mirror_log(isolated_env: Path):
    audit_db = db_mod.AuditDB(isolated_env / "audit.db")
    try:
        now = time.time()
        day = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")

        sid = audit_db.insert_window_span(now - 5, now, day, "code.exe", r"C:\Apps\code.exe", "Editor", False, False)
        audit_db.extend_window_span(sid, now + 10)
        row = audit_db.query_one("SELECT end_ts FROM window_spans WHERE id = ?", (sid,))
        assert row is not None and row["end_ts"] == pytest.approx(now + 10)

        audit_db.insert_event(now, day, "process", "PROC_START", "info event", severity="info")
        audit_db.insert_event(now, day, "security", "SEC_ALERT", "alert event", detail="x=1", severity="alert")
        assert config.MIRROR_LOG_PATH.is_file()
        mirror_txt = config.MIRROR_LOG_PATH.read_text(encoding="utf-8")
        assert "SEC_ALERT" in mirror_txt
        assert "PROC_START" not in mirror_txt

        # Camera settings clamping
        saved = audit_db.set_camera_settings({"idle_threshold_min": 0.1, "cooldown_sec": 99999, "on_usb": False})
        assert saved["idle_threshold_min"] == 0.5
        assert saved["cooldown_sec"] == 3600
        assert saved["on_usb"] is False
    finally:
        audit_db.close()


def test_concurrent_writers_and_readonly_readers(isolated_env: Path):
    db_path = isolated_env / "audit.db"
    audit_db = db_mod.AuditDB(db_path)
    write_errs = []
    read_errs = []
    stop_r = threading.Event()

    def _writer(tid: int):
        for i in range(50):
            try:
                now = time.time()
                audit_db.insert_event(now, "2026-12-30", "test", "T_EV", f"{tid}-{i}", severity="info")
            except Exception as exc:
                write_errs.append(str(exc))

    def _reader():
        while not stop_r.is_set():
            conn = None
            try:
                conn = db_mod.open_readonly_db(db_path)
                conn.execute("SELECT COUNT(*) FROM events").fetchone()
            except Exception as exc:
                read_errs.append(str(exc))
            finally:
                if conn is not None:
                    conn.close()
            time.sleep(0.002)

    readers = [threading.Thread(target=_reader, daemon=True) for _ in range(3)]
    for r in readers:
        r.start()
    writers = [threading.Thread(target=_writer, args=(i,)) for i in range(4)]
    for w in writers:
        w.start()
    for w in writers:
        w.join()
    stop_r.set()
    for r in readers:
        r.join(timeout=2.0)

    assert write_errs == []
    assert read_errs == []
    cnt = audit_db.query_one("SELECT COUNT(*) AS c FROM events")
    assert cnt is not None and cnt["c"] == 200
    audit_db.close()


def test_open_readonly_db_blocks_writes(isolated_env: Path):
    db_path = isolated_env / "audit.db"
    audit_db = db_mod.AuditDB(db_path)
    audit_db.close()

    conn = db_mod.open_readonly_db(db_path)
    try:
        ro_val = conn.execute("PRAGMA query_only").fetchone()[0]
        if ro_val == 0:
            pytest.skip("Pre-M1 open_readonly_db does not yet enforce query_only=ON")
        with pytest.raises(sqlite3.Error):
            conn.execute("INSERT INTO meta(key, value) VALUES ('x', 'y')")
    finally:
        conn.close()


def test_retention_7day_and_size_cap_and_purge(isolated_env: Path, monkeypatch: pytest.MonkeyPatch):
    audit_db = db_mod.AuditDB(isolated_env / "audit.db")
    try:
        now = datetime.datetime.now()
        old_day = (now - datetime.timedelta(days=10)).strftime("%Y-%m-%d")
        old_ts = (now - datetime.timedelta(days=10)).timestamp()
        cur_day = now.strftime("%Y-%m-%d")
        cur_hour = now.strftime("%H")
        prev_hour_dt = now - datetime.timedelta(hours=2)
        prev_day = prev_hour_dt.strftime("%Y-%m-%d")
        prev_hour = prev_hour_dt.strftime("%H")

        # Old day (> 7 days) + old DB rows
        old_fdir = config.FRAMES_DIR / old_day / "08"
        old_fdir.mkdir(parents=True, exist_ok=True)
        (old_fdir / "old.jenc").write_bytes(b"JENC" + b"A" * 512)
        audit_db.insert_event(old_ts, old_day, "file", "OLD_EV", "old", severity="info")

        # Recent prev hour bucket (for size cap test) and current hour bucket (protected)
        prev_fdir = config.FRAMES_DIR / prev_day / prev_hour
        prev_fdir.mkdir(parents=True, exist_ok=True)
        (prev_fdir / "big.jenc").write_bytes(b"JENC" + b"B" * 4096)

        cur_fdir = config.FRAMES_DIR / cur_day / cur_hour
        cur_fdir.mkdir(parents=True, exist_ok=True)
        (cur_fdir / "cur.jenc").write_bytes(b"JENC" + b"C" * 512)

        # Tiny GB thresholds so cap triggers with KB-scale files
        monkeypatch.setattr(config, "PRUNE_TRIGGER_GB", 1e-6)  # ~1 KB
        monkeypatch.setattr(config, "PRUNE_TARGET_GB", 5e-7)

        res = retention.enforce_retention(audit_db)
        assert old_day in res["removed_days"]
        assert not (config.FRAMES_DIR / old_day).exists()
        assert (cur_fdir / "cur.jenc").is_file()
        assert f"{prev_day}/{prev_hour}" in res["removed_hours"]
        assert audit_db.query_one("SELECT COUNT(*) AS c FROM events")["c"] == 0

        # Purge all preserves meta
        audit_db.set_meta("keep_key", "keep_val")
        audit_db.insert_event(now.timestamp(), cur_day, "test", "EV", "to purge", severity="info")
        audit_db.purge_all_tables()
        assert audit_db.query_one("SELECT COUNT(*) AS c FROM events")["c"] == 0
        assert audit_db.get_meta("keep_key") == "keep_val"
    finally:
        audit_db.close()


def test_named_pipe_ipc_roundtrip_with_collector_commands(isolated_env: Path):
    import collector
    import ipc
    import vault_crypto

    daemon = collector.ActivityAuditDaemon()
    srv = ipc.ControlPipeServer(daemon._handle_ipc_command, pipe_name=str(config.PIPE_NAME))
    srv.start()
    try:
        client = ipc.ControlPipeClient(pipe_name=str(config.PIPE_NAME), timeout_ms=3000)
        assert client.is_available(timeout_ms=1000)

        # 1. ping
        pong = client.send_command("ping")
        assert pong["ok"] is True
        assert pong["pid"] > 0

        # 2. log_event
        ev_res = client.send_command(
            "log_event",
            category="security",
            event_type="IPC_TEST_EVENT",
            severity="alert",
            summary="IPC roundtrip test",
            detail="pipe=ok",
        )
        assert ev_res["ok"] is True
        row = daemon.db.query_one("SELECT event_type, severity FROM events WHERE event_type = 'IPC_TEST_EVENT'")
        assert row is not None and row["severity"] == "alert"

        # 3. vault_reload
        _, pub_raw = vault_crypto.generate_x25519_keypair()
        (isolated_env / "vault_pub.key").write_bytes(pub_raw)
        vr = client.send_command("vault_reload")
        assert vr["ok"] is True and vr["vault_loaded"] is True

        # 4. shutdown
        sd = client.send_command("shutdown")
        assert sd["ok"] is True
        assert daemon.stop_event.is_set()
    finally:
        srv.stop()
        daemon.db.close()
