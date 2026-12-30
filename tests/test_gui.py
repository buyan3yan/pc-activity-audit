"""Black-box PySide6 GUI end-to-end acceptance tests (offscreen platform, isolated vault)."""
from __future__ import annotations

import datetime
import io
import os
from pathlib import Path
import socket
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from PIL import Image
import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

QtCore = pytest.importorskip("PySide6.QtCore")
QtWidgets = pytest.importorskip("PySide6.QtWidgets")
gui_app = pytest.importorskip("gui_app")

STRONG_MASTER = "GuiTestMasterKey!2026"


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _pump(app, wait_ms: int = 80, rounds: int = 12) -> None:
    from PySide6 import QtCore

    for _ in range(rounds):
        QtCore.QThreadPool.globalInstance().waitForDone(wait_ms)
        app.processEvents()
        time.sleep(0.01)


def _wait_until(app, predicate, timeout_sec: float = 5.0) -> None:
    from PySide6 import QtCore

    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        QtCore.QThreadPool.globalInstance().waitForDone(50)
        app.processEvents()
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("Timed out waiting for GUI state transition")


def _make_sample_jpg(color: tuple[int, int, int]) -> bytes:
    img = Image.new("RGB", (320, 180), color)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    return buf.getvalue()


def test_gui_end_to_end_vault_theme_replay_fuse_and_purge(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
):
    import psutil
    from PySide6 import QtWidgets
    import db as db_mod
    from gui.dialogs import SettingsDialog
    import vault_crypto

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    monkeypatch.setattr(QtWidgets.QMessageBox, "information", staticmethod(lambda *a, **kw: QtWidgets.QMessageBox.StandardButton.Ok))
    monkeypatch.setattr(QtWidgets.QMessageBox, "warning", staticmethod(lambda *a, **kw: QtWidgets.QMessageBox.StandardButton.Yes))
    monkeypatch.setattr(QtWidgets.QMessageBox, "question", staticmethod(lambda *a, **kw: QtWidgets.QMessageBox.StandardButton.Yes))

    listen_calls = []
    orig_listen = socket.socket.listen
    monkeypatch.setattr(
        socket.socket,
        "listen",
        lambda self, *a, **kw: (listen_calls.append(a), orig_listen(self, *a, **kw))[1],
    )

    win = gui_app.create_main_window()
    win.show()
    _pump(app)
    assert listen_calls == []
    assert [c for c in psutil.Process(os.getpid()).net_connections() if c.status == "LISTEN"] == []
    assert win.root_stack.currentIndex() == 0  # Auth gate initially shown

    # 1. First-time Vault Setup via AuthGateWidget
    win.auth_gate.setup(STRONG_MASTER, "2580")
    _wait_until(app, lambda: win.root_stack.currentIndex() == 1 and win._priv_raw is not None)
    assert listen_calls == []

    # Seed encrypted frames, camera photo, events, and window span for today
    pub_key = vault_crypto.load_public_key(isolated_env / "vault_pub.key")
    assert isinstance(pub_key, X25519PublicKey)

    now = time.time()
    dt = datetime.datetime.fromtimestamp(now)
    day = dt.strftime("%Y-%m-%d")
    hour = dt.strftime("%H")
    audit_db = db_mod.AuditDB(isolated_env / "audit.db")
    try:
        for i, col in enumerate(((20, 90, 180), (40, 150, 80), (190, 70, 50))):
            blob = vault_crypto.encrypt_frame_bytes(_make_sample_jpg(col), pub_key)
            rel = f"{day}/{hour}/frame_{i}.jenc"
            fp = isolated_env / "frames" / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(blob)
            audit_db.insert_frame(now - 30 + i * 10, day, hour, rel, len(blob), 320, 180, "code.exe", f"Win {i}", "change")

        cam_blob = vault_crypto.encrypt_frame_bytes(_make_sample_jpg((120, 120, 120)), pub_key)
        cam_rel = f"{day}/cam_0.jenc"
        cam_fp = isolated_env / "camera" / cam_rel
        cam_fp.parent.mkdir(parents=True, exist_ok=True)
        cam_fp.write_bytes(cam_blob)
        audit_db.insert_camera_photo(now - 15, day, cam_rel, len(cam_blob), 320, 180, "manual_test", "Visitor snap")
        audit_db.insert_event(now - 20, day, "security", "SEC_TEST", "Test alert", severity="alert")
        audit_db.insert_window_span(now - 60, now - 5, day, "code.exe", r"C:\code.exe", "Editor", False, False)
    finally:
        audit_db.close()

    # 2. Reload & verify Light/Dark theme persistence
    assert win.theme_name == "light"
    win.toggle_theme()
    _pump(app)
    assert win.theme_name == "dark"
    conn = db_mod.open_readonly_db(isolated_env / "audit.db")
    try:
        row = conn.execute("SELECT value FROM meta WHERE key = 'ui_theme'").fetchone()
        assert row is not None and row["value"] == "dark"
    finally:
        conn.close()

    # 3. Reload data -> verify timeline replay & .jenc RAM decoding -> QPixmap
    win.reload_all()
    _wait_until(
        app,
        lambda: len(win.replay_view._frames) == 3
        and win.replay_view.viewport.current_pixmap() is not None
        and not win.replay_view.viewport.current_pixmap().isNull(),
    )

    win.replay_view.step_frame(-1)
    assert win.replay_view._idx == 1
    win.replay_view.toggle_play()
    assert win.replay_view._play_timer.isActive()
    win.replay_view.stop_play()

    # Switch through all 4 views
    for vname in ("alerts", "camera", "stats", "replay"):
        win.switch_view(vname)
        _pump(app, rounds=5)

    # 4. Lock -> 5 wrong PINs trip fuse -> Master Key unlock re-arms new PIN
    win.lock()
    _pump(app)
    assert win.root_stack.currentIndex() == 0
    assert win.auth_gate._mode == "pin"

    for attempt in range(4):
        win.auth_gate.submit_pin("9999")
        _wait_until(app, lambda: not win.auth_gate._busy)
        assert win.auth_gate._mode == "pin"

    win.auth_gate.submit_pin("9999")
    _wait_until(app, lambda: not win.auth_gate._busy and win.auth_gate._mode == "master")

    win.auth_gate.submit_master(STRONG_MASTER, new_pin="4321")
    _wait_until(app, lambda: win.root_stack.currentIndex() == 1 and win._priv_raw is not None)

    # 5. Settings purge flow (Master-Key authorized) wipes frames/DB while keeping vault keys
    dlg = SettingsDialog(status_snapshot=win._status_snapshot, prepare_db_close_cb=win._prepare_for_purge, parent=win)
    purged_flag = []
    dlg.purgedAll.connect(lambda: purged_flag.append(True))
    dlg.execute_purge_all(STRONG_MASTER)
    _wait_until(app, lambda: len(purged_flag) == 1 and dlg.btn_purge_all.isEnabled())

    assert len(list((isolated_env / "frames").rglob("*.jenc"))) == 0
    assert len(list((isolated_env / "camera").rglob("*.jenc"))) == 0
    assert (isolated_env / "vault_pub.key").is_file()
    conn2 = db_mod.open_readonly_db(isolated_env / "audit.db")
    try:
        assert conn2.execute("SELECT COUNT(*) FROM frames").fetchone()[0] == 0
        assert conn2.execute("SELECT COUNT(*) FROM camera_photos").fetchone()[0] == 0
        assert conn2.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
        assert conn2.execute("SELECT COUNT(*) FROM window_spans").fetchone()[0] == 0
    finally:
        conn2.close()

    dlg.close()
    win.close()
    _pump(app, rounds=5)


def test_gui_recording_and_autostart_controls(
    isolated_env: Path, monkeypatch: pytest.MonkeyPatch
):
    from PySide6 import QtWidgets
    import db as db_mod
    import gui as gui_pkg
    from gui.dialogs import SettingsDialog
    import security_acl

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    # 1. Recording state persistence in audit.db meta
    db_path = isolated_env / "audit.db"
    db = db_mod.AuditDB(db_path)
    db.close()
    assert gui_pkg.is_recording_enabled(db_path) is True
    gui_pkg.set_recording_enabled(False, db_path)
    assert gui_pkg.is_recording_enabled(db_path) is False
    gui_pkg.set_recording_enabled(True, db_path)
    assert gui_pkg.is_recording_enabled(db_path) is True

    # 2. SettingsDialog binary recording + autostart toggle wiring (stateful R01-honest mocks)
    task_calls = []
    collector_running = [True]
    monkeypatch.setattr(gui_pkg, "is_test_or_offscreen", lambda: False)
    monkeypatch.setattr(gui_pkg, "is_collector_running", lambda: collector_running[0])

    def _fake_pipe(payload, timeout=4.0):
        if payload.get("cmd") == "shutdown":
            collector_running[0] = False
        return {"ok": True}

    def _fake_popen(*a, **kw):
        collector_running[0] = True
        return None

    monkeypatch.setattr(gui_pkg, "pipe_call", _fake_pipe)
    monkeypatch.setattr(gui_pkg.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(security_acl, "query_autostart_state", lambda tn: (False, "未启用"))
    monkeypatch.setattr(security_acl, "is_autostart_enabled", lambda tn: False)
    monkeypatch.setattr(
        security_acl,
        "enable_autostart_task",
        lambda tn, exe, cwd: (task_calls.append(("enable", tn)), True)[1],
    )
    monkeypatch.setattr(
        security_acl,
        "disable_autostart_task",
        lambda tn: (task_calls.append(("disable", tn)), True)[1],
    )

    import gui.dialogs as dialogs_mod
    monkeypatch.setattr(dialogs_mod, "is_collector_running", lambda: collector_running[0])

    dlg = SettingsDialog(status_snapshot={})
    _wait_until(app, lambda: dlg._runtime_toggles_ready)

    rec_signals = []
    dlg.recordingToggled.connect(lambda val: rec_signals.append(val))

    # Toggle recording OFF -> persists "0" in meta & verifies real exit
    dlg.chk_recording.setChecked(False)
    _wait_until(app, lambda: dlg.chk_recording.isEnabled() and len(rec_signals) == 1)
    assert rec_signals == [False]
    assert gui_pkg.is_recording_enabled(db_path) is False

    # Toggle recording ON -> persists "1" in meta & verifies real launch
    dlg.chk_recording.setChecked(True)
    _wait_until(app, lambda: dlg.chk_recording.isEnabled() and len(rec_signals) == 2)
    assert rec_signals == [False, True]
    assert gui_pkg.is_recording_enabled(db_path) is True

    # Toggle autostart ON -> OFF (mocked security_acl, zero host task touched)
    dlg.chk_autostart.setChecked(True)
    _wait_until(app, lambda: dlg.chk_autostart.isEnabled() and len(task_calls) == 1)
    dlg.chk_autostart.setChecked(False)
    _wait_until(app, lambda: dlg.chk_autostart.isEnabled() and len(task_calls) == 2)
    assert [c[0] for c in task_calls] == ["enable", "disable"]

    dlg.close()
    _pump(app, rounds=5)
