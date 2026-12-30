"""Comprehensive v3 regression tests covering all 16 verified external-review findings + custom retention."""
from __future__ import annotations

import datetime
import io
import os
from pathlib import Path
import time
from typing import Any, Dict, List

from PIL import Image
import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

QtCore = pytest.importorskip("PySide6.QtCore")
QtGui = pytest.importorskip("PySide6.QtGui")
QtTest = pytest.importorskip("PySide6.QtTest")
QtWidgets = pytest.importorskip("PySide6.QtWidgets")


def _app():
    return QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


def _wait_until(predicate, timeout_sec: float = 5.0) -> None:
    app = _app()
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        QtCore.QThreadPool.globalInstance().waitForDone(40)
        app.processEvents()
        if predicate():
            return
        time.sleep(0.015)
    raise AssertionError("Timed out waiting for condition")


def _sample_jpg(color=(30, 80, 160)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (160, 90), color).save(buf, format="JPEG", quality=75)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 1. R12: Exact path-component ignore matching (no broken double-backslashes)
# ---------------------------------------------------------------------------
def test_r12_exact_path_component_ignore():
    import config

    assert config.is_path_ignored(r"C:\dev\proj\.git\index") is True
    assert config.is_path_ignored(r"C:\dev\proj\.venv\Lib\site-packages\a.py") is True
    assert config.is_path_ignored(r"C:\dev\proj\node_modules\lodash\index.js") is True
    assert config.is_path_ignored(r"C:\dev\proj\__pycache__\mod.cpython-314.pyc") is True
    assert config.is_path_ignored(r"C:\dev\proj\AppData\Local\Temp\abc.dat") is True
    assert config.is_path_ignored(r"C:\dev\proj\draft.tmp") is True
    assert config.is_path_ignored(r"C:\dev\proj\~$report.docx") is True

    # Must NOT falsely ignore similarly named directories or real user files!
    assert config.is_path_ignored(r"C:\dev\proj\.github\workflows\ci.yml") is False
    assert config.is_path_ignored(r"C:\dev\proj\node_modules_backup\notes.txt") is False
    assert config.is_path_ignored(r"C:\dev\proj\src\report.docx") is False


# ---------------------------------------------------------------------------
# 2. R06a / R06b / R07: Cross-hour, cross-midnight, overlap & >500 spans chart
# ---------------------------------------------------------------------------
def test_r06_r07_hourly_minutes_clipping_and_over_500_spans():
    from gui.chart_widget import compute_hourly_minutes

    day = "2026-12-30"
    base = datetime.datetime(2026, 12, 30, 0, 0, 0).timestamp()

    # R06a: 09:55 -> 10:10 splits 5m into hour 9, 10m into hour 10
    hrs, total = compute_hourly_minutes(
        day,
        [{"start_ts": base + 9 * 3600 + 55 * 60, "end_ts": base + 10 * 3600 + 10 * 60, "is_idle": 0, "is_locked": 0}],
    )
    assert hrs[9] == pytest.approx(5.0, abs=1e-4)
    assert hrs[10] == pytest.approx(10.0, abs=1e-4)
    assert total == pytest.approx(900.0, abs=1e-2)

    # Multi-hour span 09:55 -> 11:25 -> 5m / 60m / 25m
    hrs2, total2 = compute_hourly_minutes(
        day,
        [{"start_ts": base + 9 * 3600 + 55 * 60, "end_ts": base + 11 * 3600 + 25 * 60, "is_idle": 0, "is_locked": 0}],
    )
    assert hrs2[9] == pytest.approx(5.0, abs=1e-4)
    assert hrs2[10] == pytest.approx(60.0, abs=1e-4)
    assert hrs2[11] == pytest.approx(25.0, abs=1e-4)
    assert total2 == pytest.approx(5400.0, abs=1e-2)

    # Overlapping spans merge without double-counting; idle/locked spans excluded
    hrs3, total3 = compute_hourly_minutes(
        day,
        [
            {"start_ts": base + 14 * 3600, "end_ts": base + 14 * 3600 + 600, "is_idle": 0, "is_locked": 0},
            {"start_ts": base + 14 * 3600 + 300, "end_ts": base + 14 * 3600 + 900, "is_idle": 0, "is_locked": 0},
            {"start_ts": base + 15 * 3600, "end_ts": base + 15 * 3600 + 600, "is_idle": 1, "is_locked": 0},
        ],
    )
    assert hrs3[14] == pytest.approx(15.0, abs=1e-4)
    assert hrs3[15] == pytest.approx(0.0, abs=1e-4)
    assert total3 == pytest.approx(900.0, abs=1e-2)

    # R06b: 600 one-minute spans across 10 hours -> exact 600 min total (no 500 cap!)
    spans_600 = [
        {"start_ts": base + i * 60, "end_ts": base + (i + 1) * 60, "is_idle": 0, "is_locked": 0}
        for i in range(600)
    ]
    hrs600, total600 = compute_hourly_minutes(day, spans_600)
    assert sum(hrs600) == pytest.approx(600.0, abs=1e-3)
    assert total600 == pytest.approx(36000.0, abs=1e-1)


# ---------------------------------------------------------------------------
# 3. R05: Windows Event Log forward-seek watermark (3,000-record backlog)
# ---------------------------------------------------------------------------
def test_r05_win_events_forward_seek_zero_skips_and_log_clear(isolated_env: Path, monkeypatch: pytest.MonkeyPatch):
    import db as db_mod
    import win_events

    audit_db = db_mod.AuditDB(isolated_env / "audit.db")
    try:
        # Build synthetic 3,000-record System log (#1001 .. #4000)
        now_dt = datetime.datetime.now()

        class _FakeRec:
            def __init__(self, rec_no: int, eid: int):
                self.RecordNumber = rec_no
                self.EventID = eid
                self.TimeGenerated = now_dt
                self.SourceName = "Microsoft-Windows-Kernel-General"
                self.StringInserts = []

        records = {r: _FakeRec(r, 12 if r in (1001, 4000) else 9999) for r in range(1001, 4001)}

        class _FakeEvtLog:
            EVENTLOG_FORWARDS_READ = 0x0004
            EVENTLOG_BACKWARDS_READ = 0x0008
            EVENTLOG_SEQUENTIAL_READ = 0x0001
            EVENTLOG_SEEK_READ = 0x0002

            @staticmethod
            def OpenEventLog(server, log_type):
                if log_type == "Security":
                    raise PermissionError("access denied")
                return log_type

            @staticmethod
            def CloseEventLog(h):
                return None

            @staticmethod
            def GetOldestEventLogRecord(h):
                return min(records.keys())

            @staticmethod
            def GetNumberOfEventLogRecords(h):
                return len(records)

            @staticmethod
            def ReadEventLog(h, flags, offset):
                if flags & _FakeEvtLog.EVENTLOG_SEEK_READ:
                    if offset not in records:
                        raise RuntimeError("seek out of range")
                    end = min(max(records.keys()) + 1, offset + 250)
                    return [records[k] for k in range(offset, end)]
                # Subsequent sequential forward call
                return []

        # Stateful cursor for sequential forward reads
        cursor = {"next": 1001}

        def _stateful_read(h, flags, offset):
            if flags & _FakeEvtLog.EVENTLOG_SEEK_READ:
                if offset not in records:
                    raise RuntimeError("seek out of range")
                cursor["next"] = offset
            cur = cursor["next"]
            if cur > max(records.keys()):
                return []
            end = min(max(records.keys()) + 1, cur + 300)
            batch = [records[k] for k in range(cur, end)]
            cursor["next"] = end
            return batch

        _FakeEvtLog.ReadEventLog = staticmethod(_stateful_read)
        monkeypatch.setattr(win_events, "win32evtlog", _FakeEvtLog)

        # First sync with max_scan=2500 -> captures oldest #1001, stops cleanly at #3500
        audit_db.set_meta("last_sys_record_id", "1000")
        c1 = win_events.sync_windows_events(audit_db, max_scan=2500)
        assert c1 == 1  # record #1001
        assert int(audit_db.get_meta("last_sys_record_id", "0")) == 3500

        # Second sync continues from #3501 -> captures newest #4000 (0 skipped!)
        c2 = win_events.sync_windows_events(audit_db, max_scan=2500)
        assert c2 == 1  # record #4000
        assert int(audit_db.get_meta("last_sys_record_id", "0")) == 4000

        # Simulated Event Log clear (records reset to #1..#5 < watermark 4000)
        records.clear()
        for r in range(1, 6):
            records[r] = _FakeRec(r, 9999)
        c3 = win_events.sync_windows_events(audit_db, max_scan=2500)
        assert c3 >= 1
        assert int(audit_db.get_meta("last_sys_record_id", "0")) == 5
        cleared = audit_db.query_all("SELECT * FROM events WHERE event_type = 'EVENTLOG_CLEARED'")
        assert len(cleared) == 1
    finally:
        audit_db.close()


# ---------------------------------------------------------------------------
# 4. R03 / R04 + Custom Retention (1–365 days, 1–500 GiB) & Quota Pause
# ---------------------------------------------------------------------------
def test_r03_r04_custom_retention_boundary_delete_and_quota_pause(isolated_env: Path, monkeypatch: pytest.MonkeyPatch):
    import db as db_mod
    import retention

    audit_db = db_mod.AuditDB(isolated_env / "audit.db")
    try:
        # Clamping & custom persistence
        s1 = audit_db.set_retention_settings({"retention_days": 0, "max_total_gb": 0.1})
        assert s1 == {"retention_days": 1, "max_total_gb": 1.0}
        s2 = audit_db.set_retention_settings({"retention_days": 999, "max_total_gb": 9999.0})
        assert s2 == {"retention_days": 365, "max_total_gb": 500.0}
        s3 = audit_db.set_retention_settings({"retention_days": 14, "max_total_gb": 50.0})
        assert s3 == {"retention_days": 14, "max_total_gb": 50.0}
        assert audit_db.get_retention_settings() == {"retention_days": 14, "max_total_gb": 50.0}

        # R03: Boundary-day exact file expiry deletion
        audit_db.set_retention_settings({"retention_days": 3, "max_total_gb": 20.0})
        now = time.time()
        cutoff = now - 3 * 86400
        boundary_day = datetime.datetime.fromtimestamp(cutoff).strftime("%Y-%m-%d")

        expired_rel = f"{boundary_day}/00/expired.jenc"
        fresh_rel = f"{boundary_day}/23/fresh.jenc"
        exp_fp = isolated_env / "frames" / expired_rel
        fresh_fp = isolated_env / "frames" / fresh_rel
        exp_fp.parent.mkdir(parents=True, exist_ok=True)
        fresh_fp.parent.mkdir(parents=True, exist_ok=True)
        exp_fp.write_bytes(b"old-frame")
        fresh_fp.write_bytes(b"new-frame")

        audit_db.insert_frame(cutoff - 3600, boundary_day, "00", expired_rel, 9, 100, 100, "a.exe", "Old", "change")
        audit_db.insert_frame(cutoff + 3600, boundary_day, "23", fresh_rel, 9, 100, 100, "a.exe", "New", "change")

        res = retention.enforce_retention(audit_db)
        assert not exp_fp.exists(), "R03: expired file inside boundary day MUST be physically deleted"
        assert fresh_fp.exists(), "Fresh file inside boundary day must remain intact"
        assert res["quota_paused"] is False

        # R04: Low disk space (< 2 GiB) triggers quota_paused=1
        monkeypatch.setattr(retention, "check_disk_free_bytes", lambda _p: 512 * 1024 * 1024)
        res_low = retention.enforce_retention(audit_db)
        assert res_low["quota_paused"] is True
        assert audit_db.get_meta("quota_paused", "0") == "1"
        assert "低于 2 GiB" in audit_db.get_meta("quota_status_msg", "")
    finally:
        audit_db.close()


# ---------------------------------------------------------------------------
# 5. R01 / R02 / R10 / R14 / Dual-Monitor Privacy / 7.1 Static Backoff
# ---------------------------------------------------------------------------
def test_r01_collector_refuses_start_when_recording_disabled(isolated_env: Path, monkeypatch: pytest.MonkeyPatch):
    import collector
    import db as db_mod

    db = db_mod.AuditDB(isolated_env / "audit.db")
    db.set_meta("recording_enabled", "0")
    db.close()

    started_hooks = []
    monkeypatch.setattr(collector, "WinEventTracker", lambda *a, **kw: started_hooks.append(True))
    daemon = collector.ActivityAuditDaemon()
    daemon.run()
    assert started_hooks == [], "R01: Collector must exit immediately when recording_enabled == '0'"


def test_r02_and_r14_honest_file_deletion_counts_and_camera_retention(isolated_env: Path, monkeypatch: pytest.MonkeyPatch):
    import collector
    import db as db_mod

    # R14: locked camera photo retains DB row
    audit_db = db_mod.AuditDB(isolated_env / "audit.db")
    try:
        cam_rel = "2026-12-30/locked_cam.jenc"
        cam_fp = isolated_env / "camera" / cam_rel
        cam_fp.parent.mkdir(parents=True, exist_ok=True)
        cam_fp.write_bytes(b"locked-photo")
        pid = audit_db.insert_camera_photo(time.time(), "2026-12-30", cam_rel, 12, 100, 100, "manual_test", "Locked")

        orig_unlink = Path.unlink

        def _deny_locked(self, *a, **kw):
            if self.name == "locked_cam.jenc":
                raise PermissionError("file in use")
            return orig_unlink(self, *a, **kw)

        monkeypatch.setattr(Path, "unlink", _deny_locked)
        ok, msg = audit_db.delete_camera_photo_safe(pid, isolated_env / "camera")
        assert ok is False
        assert "占用" in msg or "无法删除" in msg
        assert audit_db.get_camera_photo_rel_path(pid) == cam_rel
    finally:
        audit_db.close()

    # R02: purge_all_data counts ONLY actually deleted files and reports failed_file_count
    fr_fp = isolated_env / "frames" / "2026-12-30" / "10" / "locked_frame.jenc"
    fr_fp.parent.mkdir(parents=True, exist_ok=True)
    fr_fp.write_bytes(b"locked-frame")
    ok_fp = isolated_env / "frames" / "2026-12-30" / "10" / "ok_frame.jenc"
    ok_fp.write_bytes(b"ok-frame")

    orig_unlink2 = Path.unlink

    def _deny_frame(self, *a, **kw):
        if self.name in ("locked_frame.jenc", "locked_cam.jenc"):
            raise PermissionError("locked")
        return orig_unlink2(self, *a, **kw)

    monkeypatch.setattr(Path, "unlink", _deny_frame)
    daemon = collector.ActivityAuditDaemon()
    try:
        res = daemon.purge_all_data()
        assert res["removed_frame_files"] == 1
        assert res["removed_camera_files"] == 0
        assert res["failed_file_count"] == 2
        assert res["ok"] is False
    finally:
        daemon.db.close()


def test_r10_monotonic_span_and_dual_monitor_privacy_and_static_backoff(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
):
    import collector
    from auth import TwoTierVaultAuth

    auth = TwoTierVaultAuth(isolated_env)
    ok, _msg, _priv = auth.setup_vault("V3TestMasterKey!2026", "1357")
    assert ok

    daemon = collector.ActivityAuditDaemon()
    try:
        # R10: Out-of-order hook timestamp never produces negative end_ts < start_ts
        daemon._record_window_span(1000.0, "2026-12-30", "a.exe", r"C:\a.exe", "Win A", False, False)
        daemon._record_window_span(990.0, "2026-12-30", "b.exe", r"C:\b.exe", "Win B", False, False)
        spans = daemon.db.query_all("SELECT start_ts, end_ts FROM window_spans")
        assert len(spans) >= 2
        assert all(s["end_ts"] >= s["start_ts"] for s in spans)

        # Dual-monitor visible privacy window scan via EnumWindows + toggleable skip_private_browser
        fake_windows = [
            # (hwnd, visible, iconic, cloaked, rect, pid, exe, title)
            (101, True, False, False, (0, 0, 800, 600), 1001, "chrome.exe", "Docs - Google Chrome"),
            (102, True, False, False, (1920, 0, 2720, 600), 1002, "msedge.exe", "Secret - InPrivate"),
        ]
        win_map = {w[0]: w for w in fake_windows}

        monkeypatch.setattr(collector.win32gui, "EnumWindows", lambda cb, lp: [cb(w[0], lp) for w in fake_windows])
        monkeypatch.setattr(collector.win32gui, "IsWindowVisible", lambda h: win_map[h][1])
        monkeypatch.setattr(collector.win32gui, "IsIconic", lambda h: win_map[h][2])
        monkeypatch.setattr(collector.win32gui, "GetWindowText", lambda h: win_map[h][7])
        monkeypatch.setattr(collector.win32gui, "GetWindowRect", lambda h: win_map[h][4])
        monkeypatch.setattr(daemon, "_is_window_cloaked", lambda h: win_map[h][3])
        monkeypatch.setattr(collector.win32process, "GetWindowThreadProcessId", lambda h: (0, win_map[h][5]))
        pid_to_exe = {w[5]: (w[6], f"C:\\{w[6]}") for w in fake_windows}
        monkeypatch.setattr(daemon, "_get_proc_info", lambda pid: pid_to_exe.get(pid, ("", "")))

        daemon._current_exe = "chrome.exe"
        daemon._current_title = "Docs - Google Chrome"
        daemon.db.set_privacy_settings({"skip_private_browser": True})
        daemon._get_privacy_settings(force_reload=True)
        assert daemon._is_privacy_window() is True

        # User turns OFF skip_private_browser -> InPrivate no longer skipped
        daemon.db.set_privacy_settings({"skip_private_browser": False})
        daemon._get_privacy_settings(force_reload=True)
        assert daemon._is_privacy_window() is False

        # Minimized or cloaked password manager is NOT visible, whereas visible KeePassXC IS ALWAYS skipped
        fake_windows[:] = [
            (201, True, True, False, (0, 0, 800, 600), 2001, "keepassxc.exe", "KeePassXC - Minimized"),
            (202, True, False, True, (0, 0, 800, 600), 2002, "keepassxc.exe", "KeePassXC - Cloaked"),
        ]
        win_map.clear()
        win_map.update({w[0]: w for w in fake_windows})
        pid_to_exe.update({w[5]: (w[6], f"C:\\{w[6]}") for w in fake_windows})
        assert daemon._is_privacy_window() is False

        fake_windows.append((203, True, False, False, (1920, 0, 2720, 600), 2003, "keepassxc.exe", "KeePassXC - Vault"))
        win_map[203] = fake_windows[-1]
        pid_to_exe[2003] = ("keepassxc.exe", r"C:\keepassxc.exe")
        assert daemon._is_privacy_window() is True

        # 7.1 Static-screen grab backoff: 30s of identical screen makes <= 11 grabs (not 29!)
        fake_windows[:] = [(301, True, False, False, (0, 0, 800, 600), 3001, "notepad.exe", "Notes")]
        win_map.clear()
        win_map.update({w[0]: w for w in fake_windows})
        pid_to_exe[3001] = ("notepad.exe", r"C:\notepad.exe")
        static_img = Image.new("RGB", (128, 72), (50, 100, 150))
        grab_calls = []
        monkeypatch.setattr(collector.ImageGrab, "grab", lambda all_screens=True: (grab_calls.append(1), static_img)[1])
        daemon._last_frame_ts = 0.0
        daemon._last_grab_attempt_ts = 0.0
        daemon._static_streak = 0
        daemon._last_thumb = None
        daemon._pending_trigger = None
        t0 = 1767089700.0
        for sec in range(30):
            daemon._maybe_capture_frame(t0 + sec, "2026-12-30")
        assert len(grab_calls) <= 11, f"Expected backed-off grabs <= 11 over 30s static screen, got {len(grab_calls)}"
    finally:
        daemon.db.close()


# ---------------------------------------------------------------------------
# 6. 7 UI Follow-up Tests (SpotlightSearchDialog & SettingsDialog)
# ---------------------------------------------------------------------------
def test_ui_followup_spotlight_enter_error_spans_clear_and_like_escape(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
):
    import db as db_mod
    from gui.dialogs import SpotlightSearchDialog
    import gui.dialogs as dialogs_mod

    app = _app()
    now = time.time()
    day = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")
    audit_db = db_mod.AuditDB(isolated_env / "audit.db")
    try:
        audit_db.insert_frame(now - 20, day, "10", f"{day}/10/a.jenc", 10, 100, 100, "code.exe", "100%_literal_match", "change")
        audit_db.insert_window_span(now - 30, now - 10, day, "code.exe", r"C:\code.exe", "100%_literal_match", False, False)
        audit_db.insert_frame(now - 10, day, "10", f"{day}/10/b.jenc", 10, 100, 100, "code.exe", "100XYZliteral", "change")
    finally:
        audit_db.close()

    dlg = SpotlightSearchDialog()
    dlg.show()
    app.processEvents()

    # Follow-up 1: Enter triggers run_search ONLY ONCE
    calls = []
    orig_run = dlg.run_search
    dlg.edt_query.setText("100%_literal")
    dlg.edt_query.setFocus()
    app.processEvents()
    monkeypatch.setattr(dlg, "run_search", lambda: calls.append(1))
    QtTest.QTest.keyClick(dlg.edt_query, QtCore.Qt.Key.Key_Return)
    app.processEvents()
    assert len(calls) == 1, f"Enter should trigger run_search once, got {len(calls)}"

    # Follow-up 3 & 7: Both frames AND spans shown + LIKE %/_ escaped literally (100XYZliteral excluded)
    monkeypatch.setattr(dlg, "run_search", orig_run)
    dlg.run_search()
    _wait_until(lambda: dlg.results_list.count() >= 4)
    texts = [dlg.results_list.item(i).text() for i in range(dlg.results_list.count())]
    joined = "\n".join(texts)
    assert "屏幕记录 (1)" in joined
    assert "窗口使用记录 (1)" in joined
    assert "100XYZliteral" not in joined

    # Follow-up 4: Clearing query while in-flight rejects stale results
    def _slow_open(*a, **kw):
        time.sleep(0.15)
        return dialogs_mod.open_tracked_readonly_db.__wrapped__(*a, **kw) if hasattr(dialogs_mod.open_tracked_readonly_db, "__wrapped__") else db_mod.open_readonly_db(isolated_env / "audit.db")

    orig_open = dialogs_mod.open_tracked_readonly_db
    monkeypatch.setattr(dialogs_mod, "open_tracked_readonly_db", lambda *a, **kw: (time.sleep(0.15), orig_open(*a, **kw))[1])
    dlg.edt_query.setText("code.exe")
    dlg.run_search()
    dlg.edt_query.clear()
    _wait_until(lambda: QtCore.QThreadPool.globalInstance().activeThreadCount() == 0)
    app.processEvents()
    assert dlg.results_list.count() == 1
    assert "输入关键词" in dlg.results_list.item(0).text()

    # Follow-up 2: DB error clears "正在检索..." and displays retry notice
    monkeypatch.setattr(dialogs_mod, "open_tracked_readonly_db", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("disk offline")))
    dlg.edt_query.setText("code")
    dlg.run_search()
    _wait_until(lambda: dlg.results_list.count() == 1 and "检索失败" in dlg.results_list.item(0).text())
    assert "正在检索" not in dlg.results_list.item(0).text()
    dlg.close()


def test_ui_followup_settings_zero_datachanged_and_r01_stop_failure_and_custom_retention(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
):
    import db as db_mod
    import gui as gui_pkg
    from gui.dialogs import SettingsDialog
    import gui.dialogs as dialogs_mod
    import security_acl

    app = _app()
    db = db_mod.AuditDB(isolated_env / "audit.db")
    db.close()

    monkeypatch.setattr(gui_pkg, "is_test_or_offscreen", lambda: False)
    monkeypatch.setattr(security_acl, "query_autostart_state", lambda tn: (None, "查询超时"))
    monkeypatch.setattr(dialogs_mod, "is_collector_running", lambda: True)
    monkeypatch.setattr(dialogs_mod, "stop_collector_process", lambda: False)  # Simulate stubborn collector!

    dlg = SettingsDialog(status_snapshot={})
    _wait_until(lambda: dlg._runtime_toggles_ready and dlg.btn_save_retention.isEnabled())

    # Autostart unknown state is surfaced honestly (not falsely silent False)
    assert "未知" in dlg.chk_autostart.text()

    # Follow-up 5 + R01: Toggling recording OFF when stop fails reverts checkbox & emits 0 dataChanged!
    dc_hits = []
    rec_hits = []
    dlg.dataChanged.connect(lambda: dc_hits.append(1))
    dlg.recordingToggled.connect(lambda v: rec_hits.append(v))

    dlg.chk_recording.setChecked(False)
    _wait_until(lambda: dlg.chk_recording.isEnabled() and len(rec_hits) == 1)
    assert rec_hits == [True], "R01: Failed stop must report actual running=True"
    assert dlg.chk_recording.isChecked() is True
    assert "失败" in dlg.lbl_rec_msg.text()
    assert dc_hits == [], "Recording toggle must emit 0 dataChanged signals"

    # Custom retention save via SettingsDialog updates DB, button label, and emits statusChanged (not dataChanged)
    st_hits = []
    dlg.statusChanged.connect(lambda: st_hits.append(1))
    dlg.spin_ret_days.setValue(30)
    dlg.spin_ret_gb.setValue(50.0)
    dlg.btn_save_retention.click()
    _wait_until(lambda: dlg.btn_save_retention.isEnabled() and len(st_hits) == 1)
    assert "30 天 / 50 GiB" in dlg.btn_prune_now.text()
    assert dc_hits == []

    db2 = db_mod.AuditDB(isolated_env / "audit.db")
    try:
        assert db2.get_retention_settings() == {"retention_days": 30, "max_total_gb": 50.0}
    finally:
        db2.close()
    dlg.close()


# ---------------------------------------------------------------------------
# 7. R08 / R09 / R11 / R13 / R15 / Refresh-Swallow & Keyset Pagination
# ---------------------------------------------------------------------------
def test_r08_r09_r11_r13_r15_mainwindow_races_lock_and_pagination(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
):
    from auth import TwoTierVaultAuth
    import db as db_mod
    from gui.dialogs import ZoomDialog
    from gui.main_window import MainWindow
    import gui.main_window as mw_mod
    import gui.views_replay as vr_mod
    import vault_crypto

    app = _app()
    monkeypatch.setattr(QtWidgets.QMessageBox, "information", staticmethod(lambda *a, **kw: QtWidgets.QMessageBox.StandardButton.Ok))
    monkeypatch.setattr(QtWidgets.QMessageBox, "warning", staticmethod(lambda *a, **kw: QtWidgets.QMessageBox.StandardButton.Ok))

    auth = TwoTierVaultAuth(isolated_env)
    ok, _msg, priv_raw = auth.setup_vault("V3MainWinMaster!2026", "2468")
    assert ok and priv_raw is not None
    pub = vault_crypto.load_public_key(isolated_env / "vault_pub.key")

    now = time.time()
    today = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")
    yest_dt = datetime.datetime.fromtimestamp(now - 86400)
    yest = yest_dt.strftime("%Y-%m-%d")

    audit_db = db_mod.AuditDB(isolated_env / "audit.db")
    try:
        # Seed 2 frames on today for R09 test
        for i, col in enumerate(((10, 20, 220), (220, 40, 20))):
            blob = vault_crypto.encrypt_frame_bytes(_sample_jpg(col), pub)
            rel = f"{today}/10/f{i}.jenc"
            fp = isolated_env / "frames" / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(blob)
            audit_db.insert_frame(now - 100 + i * 30, today, "10", rel, len(blob), 160, 90, "app.exe", f"Frame {i}", "change")

        # Seed 210 events with tied timestamps on today for keyset pagination
        tied_ts = now - 50
        for i in range(210):
            audit_db.insert_event(tied_ts - (i // 5), today, "file", "FILE_CREATED", f"File {i}", severity="info")

        # Seed 505 SEC_LOGON_FAIL + 3 SCREEN_UNLOCK + 2 SECURE_DESKTOP_FLASH for R13 & R15
        for i in range(505):
            audit_db.insert_event(now - 200 - i * 0.01, today, "security", "SEC_LOGON_FAIL", f"Fail {i}", severity="alert")
        for i in range(3):
            audit_db.insert_event(now - 300 - i, today, "system", "SCREEN_UNLOCK", f"Unlock {i}", severity="warn")
        for i in range(2):
            audit_db.insert_event(now - 350 - i, today, "system", "SECURE_DESKTOP_FLASH", f"Flash {i}", severity="info")

        # Seed distinct active span on yesterday (1800s) vs today (60s) for R07
        y_base = datetime.datetime(yest_dt.year, yest_dt.month, yest_dt.day, 10, 0, 0).timestamp()
        audit_db.insert_window_span(y_base, y_base + 1800, yest, "word.exe", r"C:\word.exe", "Doc", False, False)
        audit_db.insert_window_span(now - 60, now, today, "code.exe", r"C:\code.exe", "Code", False, False)
    finally:
        audit_db.close()

    win = MainWindow()
    win.show()
    win._on_unlocked(priv_raw)
    _wait_until(lambda: len(win.replay_view._frames) == 2 and win.replay_view.event_model.rowCount() == 80)

    # Keyset pagination: load all remaining pages -> exact total count with 0 duplicate IDs
    expected_total = win.replay_view._feed_total
    assert expected_total == 210 + 505 + 3 + 2
    while win.replay_view._feed_has_more:
        prev_cnt = win.replay_view.event_model.rowCount()
        win.replay_view._load_next_event_page()
        _wait_until(lambda c=prev_cnt: (not win.replay_view._feed_loading_more) and win.replay_view.event_model.rowCount() > c)
    all_ids = [r["id"] for r in win.replay_view._events]
    assert len(all_ids) == expected_total
    assert len(set(all_ids)) == expected_total, "Keyset pagination must have 0 duplicates and 0 gaps"

    # R13 & R15: AlertsView KPIs use full SQL COUNT(*) (505 fails, 3 unlocks — NOT 500 or 508!)
    win.switch_view("alerts")
    _wait_until(lambda: win.alerts_view.lbl_fail.text() == "505")
    assert win.alerts_view.lbl_unlock.text() == "3"
    assert win.alerts_view.lbl_fail.text() == "505"

    # R07: Selecting yesterday shows yesterday's 30m active duration (not today's 1m)
    win.switch_view("replay")
    win._load_day(yest)
    _wait_until(lambda: win.stats_view._day == yest)
    assert "30分" in win.stats_view.lbl_active_total.text()
    assert yest in win.stats_view.lbl_active_total.text()

    # Refresh swallowing fix: _poll_status_only firing right after reload_all still executes _load_day
    day_loads = []
    orig_load_day = win._load_day
    monkeypatch.setattr(win, "_load_day", lambda d, target_ts=None: (day_loads.append(d), orig_load_day(d, target_ts))[1])
    win.reload_all()
    win._poll_status_only()
    _wait_until(lambda: len(day_loads) >= 1)

    # R09: Cache hit bumps _render_gen so earlier slower decode cannot overwrite current frame
    win._load_day(today)
    _wait_until(lambda: len(win.replay_view._frames) == 2 and win.replay_view.viewport.current_pixmap() is not None)
    # Prime cache for frame 1 (already loaded at idx=1), slow down decrypt for frame 0
    orig_dec = vr_mod.decrypt_frame_bytes
    monkeypatch.setattr(vr_mod, "decrypt_frame_bytes", lambda data, key: (time.sleep(0.15), orig_dec(data, key))[1])
    win.replay_view.step_frame(-1)  # Starts slow decode for frame 0
    win.replay_view.step_frame(1)  # Instant cache hit for frame 1 -> MUST bump _render_gen!
    _wait_until(lambda: not win.replay_view._decode_in_flight)
    assert win.replay_view._idx == 1
    assert "Frame 1" in win.replay_view.lbl_caption.text()

    # R11: Lock immediately closes open ZoomDialog & clears views
    pm = QtGui.QPixmap(64, 64)
    pm.fill(QtGui.QColor("#0071E3"))
    zd = ZoomDialog(pm, parent=win)
    win._register_dialog(zd)
    zd.show()
    app.processEvents()
    assert zd.isVisible()

    win.lock()
    app.processEvents()
    assert not zd.isVisible(), "R11: ZoomDialog MUST close immediately on MainWindow.lock()"
    assert win.root_stack.currentIndex() == 0
    assert win._priv_raw is None
    assert win.replay_view.event_model.rowCount() == 0
    assert win.alerts_view.alerts_model.rowCount() == 0

    # Follow-up 6: _open_dialogs is empty after lock / close
    assert win._open_dialogs == []

    win.close()
    app.processEvents()
