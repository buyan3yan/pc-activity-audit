"""Main native PySide6 desktop window orchestrating AuthGate, Sidebar, Topbar, 4 Views & Dialogs."""
from __future__ import annotations

import ctypes
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

import psutil
from PySide6 import QtCore, QtGui, QtWidgets

from auth import SESSION_TTL_SEC, TwoTierVaultAuth
from gui import (
    close_all_gui_db_connections,
    close_tracked_readonly_db,
    get_data_paths,
    is_collector_running,
    is_recording_enabled,
    is_test_or_offscreen,
    make_svg_icon,
    open_tracked_readonly_db,
    pipe_call,
    run_in_worker,
    start_collector_process,
    stop_collector_process,
)
from gui.auth_gate import AuthGateWidget
from gui.dialogs import SettingsDialog, SpotlightSearchDialog, ZoomDialog
from gui.theme import (
    apply_win32_titlebar_theme,
    build_stylesheet,
    get_theme_colors,
    load_seen_ts_from_db,
    load_theme_from_db,
    save_seen_ts_to_db,
    save_theme_to_db,
)
from gui.views_alerts import AlertsView
from gui.views_camera import CameraView
from gui.views_replay import ReplayView
from gui.views_stats import StatsView
from retention import compute_dir_size_bytes


def _probe_daemon_health() -> Dict[str, Any]:
    """Query collector via Named Pipe ping first, falling back to daemon.pid + psutil."""
    resp = pipe_call({"cmd": "ping"}, timeout=0.8)
    if isinstance(resp, dict) and resp.get("ok"):
        return {
            "running": True,
            "pid": resp.get("pid"),
            "rss_mb": round(float(resp.get("rss_mb", 0.0)), 1),
            "cpu_pct": round(float(resp.get("cpu_pct", 0.0)), 1),
        }

    pid_file = get_data_paths()["pid_file"]
    pid = None
    running = False
    rss_mb = 0.0
    cpu_pct = 0.0
    if pid_file.is_file():
        try:
            pid = int(pid_file.read_text(encoding="utf-8").strip())
            if psutil.pid_exists(pid):
                p = psutil.Process(pid)
                if p.is_running() and p.status() != psutil.STATUS_ZOMBIE:
                    running = True
                    rss_mb = round(p.memory_info().rss / (1024 * 1024), 1)
                    cpu_pct = round(p.cpu_percent(interval=None), 1)
        except Exception:
            pass
    return {"running": running, "pid": pid, "rss_mb": rss_mb, "cpu_pct": cpu_pct}


class MainWindow(QtWidgets.QMainWindow):
    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("PC Activity Audit · 本地加密审计终端")
        self.resize(1360, 840)
        self.setMinimumSize(960, 640)

        paths = get_data_paths()
        self._theme: str = load_theme_from_db(paths["db_path"])
        self._priv_raw: Optional[bytes] = None
        self._days: List[str] = []
        self._day: str = ""
        self._active_view: str = "replay"
        self._status_snapshot: Dict[str, Any] = {}
        self._alerts_seen_ts: float = load_seen_ts_from_db(paths["db_path"], "alerts_seen_ts")
        self._camera_seen_ts: float = load_seen_ts_from_db(paths["db_path"], "camera_seen_ts")
        self._last_activity_mono: float = time.monotonic()
        self._loading_gen: int = 0
        self._user_stopped_recording: bool = not is_recording_enabled(paths["db_path"])
        self._force_quit: bool = False
        self._tray: Optional[QtWidgets.QSystemTrayIcon] = None
        self._tray_act_toggle: Optional[QtGui.QAction] = None

        self._build_ui()
        self._init_system_tray()
        self._apply_theme(self._theme, persist=False)
        self._sync_recording_indicators(not self._user_stopped_recording)

        # Idle auto-lock timer (15 minutes = SESSION_TTL_SEC)
        self._idle_timer = QtCore.QTimer(self)
        self._idle_timer.setInterval(15_000)
        self._idle_timer.timeout.connect(self._check_idle_timeout)
        self._idle_timer.start()

        # Daemon status & background refresh poll (every 12s while unlocked)
        self._health_timer = QtCore.QTimer(self)
        self._health_timer.setInterval(12_000)
        self._health_timer.timeout.connect(self._poll_status_only)
        self._health_timer.start()

        app = QtWidgets.QApplication.instance()
        if app is not None:
            app.installEventFilter(self)

        self._setup_shortcuts()
        QtCore.QTimer.singleShot(120, self.ensure_collector_started)

    @property
    def theme_name(self) -> str:
        return self._theme

    def showEvent(self, event: QtGui.QShowEvent) -> None:
        super().showEvent(event)
        apply_win32_titlebar_theme(self, self._theme == "dark")

    def closeEvent(self, event: QtGui.QCloseEvent) -> None:
        if self._tray is not None and not self._force_quit:
            event.ignore()
            self.hide()
            return
        self._clear_private_key()
        close_all_gui_db_connections()
        if self._tray is not None:
            self._tray.hide()
        super().closeEvent(event)

    def eventFilter(self, obj: QtCore.QObject, event: QtCore.QEvent) -> bool:
        etype = event.type()
        if etype in (
            QtCore.QEvent.Type.MouseButtonPress,
            QtCore.QEvent.Type.KeyPress,
            QtCore.QEvent.Type.Wheel,
        ):
            self._last_activity_mono = time.monotonic()
        return super().eventFilter(obj, event)

    def _build_ui(self) -> None:
        self.root_stack = QtWidgets.QStackedWidget()
        self.setCentralWidget(self.root_stack)

        # Page 0: Two-Tier Vault Gate
        self.auth_gate = AuthGateWidget()
        self.auth_gate.unlocked.connect(self._on_unlocked)
        self.root_stack.addWidget(self.auth_gate)

        # Page 1: App Shell
        app_root = QtWidgets.QWidget()
        app_root.setObjectName("AppRoot")
        shell = QtWidgets.QHBoxLayout(app_root)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        # --- Sidebar (232px) ---
        sidebar = QtWidgets.QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(232)
        sbl = QtWidgets.QVBoxLayout(sidebar)
        sbl.setContentsMargins(14, 18, 14, 16)
        sbl.setSpacing(10)

        # Brand
        brand_row = QtWidgets.QHBoxLayout()
        brand_row.setSpacing(10)
        brand_icon = QtWidgets.QLabel()
        brand_icon.setFixedSize(32, 32)
        brand_icon.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        brand_icon.setStyleSheet(
            "background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #2997FF, stop:1 #0071E3); border-radius: 9px;"
        )
        brand_icon.setPixmap(
            make_svg_icon(
                '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
                color="#FFFFFF",
                size=16,
                stroke_width=2.2,
            ).pixmap(16, 16)
        )
        brand_txt = QtWidgets.QVBoxLayout()
        brand_txt.setSpacing(1)
        btitle = QtWidgets.QLabel("Activity Audit")
        btitle.setStyleSheet("font-size: 15px; font-weight: 700;")
        sub_row = QtWidgets.QHBoxLayout()
        sub_row.setSpacing(5)
        self.dot_live = QtWidgets.QLabel()
        self.dot_live.setFixedSize(7, 7)
        self.dot_live.setStyleSheet("background-color: #28CD41; border-radius: 3.5px;")
        self.lbl_daemon = QtWidgets.QLabel("正在检测状态...")
        self.lbl_daemon.setObjectName("MutedLabel")
        self.lbl_daemon.setStyleSheet("font-size: 11.5px;")
        sub_row.addWidget(self.dot_live)
        sub_row.addWidget(self.lbl_daemon, 1)
        brand_txt.addWidget(btitle)
        brand_txt.addLayout(sub_row)
        brand_row.addWidget(brand_icon)
        brand_row.addLayout(brand_txt, 1)
        sbl.addLayout(brand_row)

        self.btn_rec_toggle = QtWidgets.QPushButton("后台记录：已开启")
        self.btn_rec_toggle.setObjectName("PillButton")
        self.btn_rec_toggle.setMinimumHeight(30)
        self.btn_rec_toggle.clicked.connect(self.toggle_recording)
        sbl.addWidget(self.btn_rec_toggle)
        sbl.addSpacing(4)

        nav_lbl = QtWidgets.QLabel("视图")
        nav_lbl.setObjectName("SectionLabel")
        sbl.addWidget(nav_lbl)

        self._nav_btns: Dict[str, QtWidgets.QPushButton] = {}
        self._nav_badges: Dict[str, QtWidgets.QLabel] = {}
        nav_specs = [
            ("replay", "时间轴回放", '<polygon points="6 4 20 12 6 20 6 4"/>'),
            ("alerts", "安全异常", '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>'),
            ("camera", "摄像头抓拍", '<path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/>'),
            ("stats", "屏幕使用统计", '<rect x="3" y="12" width="4" height="8" rx="1"/><rect x="10" y="6" width="4" height="14" rx="1"/><rect x="17" y="9" width="4" height="11" rx="1"/>'),
        ]
        for key, label, svg_body in nav_specs:
            btn = QtWidgets.QPushButton(label)
            btn.setObjectName("NavButton")
            btn.setMinimumHeight(38)
            btn.setProperty("svg_body", svg_body)
            btn.setProperty("active", "true" if key == "replay" else "false")
            btn.clicked.connect(lambda _=False, k=key: self.switch_view(k))

            # Optional unread badge inside button row
            hl = QtWidgets.QHBoxLayout(btn)
            hl.setContentsMargins(0, 0, 10, 0)
            hl.addStretch(1)
            if key in ("alerts", "camera"):
                badge = QtWidgets.QLabel("0")
                badge.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
                bcol = "#FF3B30" if key == "alerts" else "#0071E3"
                badge.setStyleSheet(
                    f"background-color: {bcol}; color: #FFFFFF; font-family: 'Cascadia Mono','Consolas',monospace;"
                    "font-size: 11px; font-weight: 700; border-radius: 9px; padding: 1px 6px;"
                )
                badge.hide()
                hl.addWidget(badge)
                self._nav_badges[key] = badge

            self._nav_btns[key] = btn
            sbl.addWidget(btn)

        sbl.addStretch(1)

        # Storage Meter Card
        st_card = QtWidgets.QFrame()
        st_card.setObjectName("StorageCard")
        stl = QtWidgets.QVBoxLayout(st_card)
        stl.setContentsMargins(12, 11, 12, 11)
        stl.setSpacing(6)
        st_top = QtWidgets.QHBoxLayout()
        st_t = QtWidgets.QLabel("7 天加密存储")
        st_t.setStyleSheet("font-size: 12px; font-weight: 600;")
        self.lbl_storage = QtWidgets.QLabel("-- / 20 GB")
        self.lbl_storage.setObjectName("MonoLabel")
        self.lbl_storage.setStyleSheet("font-size: 11.5px;")
        st_top.addWidget(st_t)
        st_top.addStretch(1)
        st_top.addWidget(self.lbl_storage)
        stl.addLayout(st_top)

        self.storage_bar = QtWidgets.QProgressBar()
        self.storage_bar.setRange(0, 1000)
        self.storage_bar.setValue(0)
        self.storage_bar.setTextVisible(False)
        self.storage_bar.setFixedHeight(6)
        stl.addWidget(self.storage_bar)

        self.lbl_enc_state = QtWidgets.QLabel("X25519 · AES-256")
        self.lbl_enc_state.setStyleSheet("color: #28CD41; font-size: 11px; font-weight: 600;")
        stl.addWidget(self.lbl_enc_state)
        sbl.addWidget(st_card)

        # Sidebar Footer Buttons (Settings + Theme Toggle)
        foot_row = QtWidgets.QHBoxLayout()
        foot_row.setSpacing(6)
        self.btn_settings = QtWidgets.QPushButton("安全与设置")
        self.btn_settings.setObjectName("PillButton")
        self.btn_settings.setMinimumHeight(34)
        self.btn_theme = QtWidgets.QPushButton()
        self.btn_theme.setObjectName("PillButton")
        self.btn_theme.setToolTip("切换浅色与深色外观")
        self.btn_theme.setFixedSize(36, 34)
        foot_row.addWidget(self.btn_settings, 1)
        foot_row.addWidget(self.btn_theme)
        sbl.addLayout(foot_row)
        shell.addWidget(sidebar)

        # --- Right Main Workspace ---
        main_col = QtWidgets.QWidget()
        mcl = QtWidgets.QVBoxLayout(main_col)
        mcl.setContentsMargins(0, 0, 0, 0)
        mcl.setSpacing(0)

        # Topbar (56px)
        topbar = QtWidgets.QFrame()
        topbar.setObjectName("Topbar")
        topbar.setFixedHeight(56)
        tbl = QtWidgets.QHBoxLayout(topbar)
        tbl.setContentsMargins(20, 8, 20, 8)
        tbl.setSpacing(14)

        date_pill = QtWidgets.QFrame()
        date_pill.setObjectName("DatePill")
        dpl = QtWidgets.QHBoxLayout(date_pill)
        dpl.setContentsMargins(4, 3, 4, 3)
        dpl.setSpacing(4)
        self.btn_prev_day = QtWidgets.QPushButton("‹")
        self.btn_prev_day.setObjectName("SegButton")
        self.btn_prev_day.setFixedSize(26, 26)
        self.btn_prev_day.setToolTip("前一日")
        self.cmb_day = QtWidgets.QComboBox()
        self.cmb_day.setObjectName("DateCombo")
        self.cmb_day.setMinimumWidth(124)
        self.btn_next_day = QtWidgets.QPushButton("›")
        self.btn_next_day.setObjectName("SegButton")
        self.btn_next_day.setFixedSize(26, 26)
        self.btn_next_day.setToolTip("后一日")
        dpl.addWidget(self.btn_prev_day)
        dpl.addWidget(self.cmb_day)
        dpl.addWidget(self.btn_next_day)
        tbl.addWidget(date_pill)

        self.btn_search = QtWidgets.QPushButton("  搜索近 7 天窗口、文件或安全事件      Ctrl K")
        self.btn_search.setObjectName("SpotlightButton")
        self.btn_search.setMinimumHeight(34)
        self.btn_search.setMaximumWidth(460)
        tbl.addWidget(self.btn_search, 1)
        tbl.addStretch(1)

        self.btn_refresh = QtWidgets.QPushButton("刷新")
        self.btn_refresh.setObjectName("PillButton")
        self.btn_lock = QtWidgets.QPushButton("安全锁定")
        self.btn_lock.setObjectName("PillButton")
        tbl.addWidget(self.btn_refresh)
        tbl.addWidget(self.btn_lock)
        mcl.addWidget(topbar)

        # Stage Views
        stage_wrap = QtWidgets.QWidget()
        stage_wrap.setObjectName("StageWrap")
        swl = QtWidgets.QVBoxLayout(stage_wrap)
        swl.setContentsMargins(0, 0, 0, 0)
        self.view_stack = QtWidgets.QStackedWidget()

        self.replay_view = ReplayView()
        self.alerts_view = AlertsView()
        self.camera_view = CameraView()
        self.stats_view = StatsView()

        self.view_stack.addWidget(self.replay_view)
        self.view_stack.addWidget(self.alerts_view)
        self.view_stack.addWidget(self.camera_view)
        self.view_stack.addWidget(self.stats_view)
        swl.addWidget(self.view_stack)
        mcl.addWidget(stage_wrap, 1)

        shell.addWidget(main_col, 1)
        self.root_stack.addWidget(app_root)
        self.root_stack.setCurrentWidget(self.auth_gate)

        # Wire Signals
        self.btn_theme.clicked.connect(self.toggle_theme)
        self.btn_settings.clicked.connect(self.open_settings)
        self.btn_search.clicked.connect(self.open_search)
        self.btn_refresh.clicked.connect(self.reload_all)
        self.btn_lock.clicked.connect(self.lock)
        self.cmb_day.currentTextChanged.connect(self._on_day_selected)
        self.btn_prev_day.clicked.connect(self._prev_day)
        self.btn_next_day.clicked.connect(self._next_day)

        self.replay_view.zoomRequested.connect(self._open_zoom)
        self.camera_view.zoomRequested.connect(self._open_zoom)
        self.alerts_view.jumpToTimestamp.connect(self.jump_to)
        self.camera_view.jumpToTimestamp.connect(self.jump_to)
        self.stats_view.jumpToTimestamp.connect(self.jump_to)
        self.camera_view.openSettingsRequested.connect(self.open_settings)
        self.camera_view.dataChanged.connect(self.reload_all)

    def _setup_shortcuts(self) -> None:
        sc_search = QtGui.QShortcut(QtGui.QKeySequence("Ctrl+K"), self)
        sc_search.activated.connect(self.open_search)

        sc_left = QtGui.QShortcut(QtGui.QKeySequence(QtCore.Qt.Key.Key_Left), self)
        sc_left.activated.connect(self._shortcut_left)

        sc_right = QtGui.QShortcut(QtGui.QKeySequence(QtCore.Qt.Key.Key_Right), self)
        sc_right.activated.connect(self._shortcut_right)

        sc_space = QtGui.QShortcut(QtGui.QKeySequence(QtCore.Qt.Key.Key_Space), self)
        sc_space.activated.connect(self._shortcut_space)

    def _editing_text(self) -> bool:
        fw = QtWidgets.QApplication.focusWidget()
        return isinstance(fw, (QtWidgets.QLineEdit, QtWidgets.QTextEdit, QtWidgets.QPlainTextEdit, QtWidgets.QAbstractSpinBox, QtWidgets.QComboBox))

    def _shortcut_left(self) -> None:
        if self.root_stack.currentIndex() == 1 and self._active_view == "replay" and not self._editing_text():
            self.replay_view.stop_play()
            self.replay_view.step_frame(-1)

    def _shortcut_right(self) -> None:
        if self.root_stack.currentIndex() == 1 and self._active_view == "replay" and not self._editing_text():
            self.replay_view.stop_play()
            self.replay_view.step_frame(1)

    def _shortcut_space(self) -> None:
        if self.root_stack.currentIndex() == 1 and self._active_view == "replay" and not self._editing_text():
            self.replay_view.toggle_play()

    def _init_system_tray(self) -> None:
        if is_test_or_offscreen() or not QtWidgets.QSystemTrayIcon.isSystemTrayAvailable():
            return
        tray = QtWidgets.QSystemTrayIcon(self)
        menu = QtWidgets.QMenu(self)
        act_open = menu.addAction("显示主界面")
        act_open.triggered.connect(self.show_from_tray)
        self._tray_act_toggle = menu.addAction("停止后台记录")
        self._tray_act_toggle.triggered.connect(self.toggle_recording)
        menu.addSeparator()
        act_quit = menu.addAction("退出程序")
        act_quit.triggered.connect(self.quit_completely)
        tray.setContextMenu(menu)
        tray.activated.connect(self._on_tray_activated)
        self._tray = tray
        self._sync_recording_indicators(not self._user_stopped_recording)
        tray.show()

    def _on_tray_activated(self, reason: QtWidgets.QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QtWidgets.QSystemTrayIcon.ActivationReason.Trigger,
            QtWidgets.QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.show_from_tray()

    def show_from_tray(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def quit_completely(self) -> None:
        self._force_quit = True
        if self._tray is not None:
            self._tray.hide()
        self.close()
        app = QtWidgets.QApplication.instance()
        if app is not None:
            app.quit()

    def _sync_recording_indicators(self, running: bool) -> None:
        if hasattr(self, "btn_rec_toggle"):
            self.btn_rec_toggle.setText("后台记录：已开启" if running else "后台记录：已停止")
        if self._tray is not None:
            color = "#28CD41" if running else "#86868B"
            self._tray.setIcon(
                make_svg_icon(
                    '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
                    color=color,
                    size=18,
                    stroke_width=2.2,
                )
            )
            self._tray.setToolTip("PC Activity Audit · 正在记录" if running else "PC Activity Audit · 已停止")
            if self._tray_act_toggle is not None:
                self._tray_act_toggle.setText("停止后台记录" if running else "开启后台记录")

    def toggle_recording(self) -> None:
        target_on = self._user_stopped_recording or not is_collector_running()
        self.btn_rec_toggle.setEnabled(False)

        def _work():
            if target_on:
                start_collector_process()
                return True
            stop_collector_process()
            return False

        def _done(new_state: bool):
            self.btn_rec_toggle.setEnabled(True)
            self._user_stopped_recording = not new_state
            self._sync_recording_indicators(new_state)
            self.dot_live.setStyleSheet(
                f"background-color: {'#28CD41' if new_state else '#FF3B30'}; border-radius: 3.5px;"
            )
            self.lbl_daemon.setText("正在启动..." if new_state else "已停止记录")
            if self._priv_raw is not None:
                self._load_status(load_day_after=False)

        def _err(_msg: str):
            self.btn_rec_toggle.setEnabled(True)

        run_in_worker(_work, _done, _err, parent=self)

    def _on_recording_toggled_from_dialog(self, enabled: bool) -> None:
        self._user_stopped_recording = not enabled
        self._sync_recording_indicators(enabled)

    def ensure_collector_started(self) -> None:
        """Auto-start PCActivityAuditCollector if enabled and not already running (skipped in offscreen/pytest)."""
        if is_test_or_offscreen() or os.environ.get("PC_AUDIT_NO_AUTOSTART", "") == "1":
            return
        if self._user_stopped_recording or not is_recording_enabled():
            self._sync_recording_indicators(False)
            return
        start_collector_process()
        self._sync_recording_indicators(True)

    def toggle_theme(self) -> None:
        next_theme = "dark" if self._theme == "light" else "light"
        self._apply_theme(next_theme, persist=True)

    def _apply_theme(self, theme_name: str, persist: bool = True) -> None:
        self._theme = "dark" if theme_name == "dark" else "light"
        colors = get_theme_colors(self._theme)
        self.setStyleSheet(build_stylesheet(self._theme))
        apply_win32_titlebar_theme(self, self._theme == "dark")

        # Update dynamic widget colors & icons
        for key, btn in self._nav_btns.items():
            svg_body = btn.property("svg_body") or ""
            is_act = (key == self._active_view)
            btn.setProperty("active", "true" if is_act else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
            icon_col = "#FFFFFF" if is_act else colors["text_2"]
            btn.setIcon(make_svg_icon(svg_body, color=icon_col, size=16))
            btn.setIconSize(QtCore.QSize(16, 16))

        theme_svg = (
            '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/>'
            '<line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/>'
            '<line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/>'
            '<line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/>'
            '<line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>'
            if self._theme == "dark"
            else '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>'
        )
        self.btn_theme.setIcon(make_svg_icon(theme_svg, color=colors["text_2"], size=15))
        self.btn_settings.setIcon(
            make_svg_icon(
                '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
                color=colors["text_2"],
                size=14,
            )
        )
        self.btn_search.setIcon(
            make_svg_icon(
                '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
                color=colors["text_3"],
                size=14,
            )
        )

        self.replay_view.set_theme_colors(colors)
        self.alerts_view.set_theme_colors(colors)
        self.camera_view.set_theme_colors(colors)
        self.stats_view.set_theme_colors(colors)

        if persist:
            try:
                save_theme_to_db(get_data_paths()["db_path"], self._theme)
            except Exception:
                pass

    def _on_unlocked(self, priv_raw: bytes) -> None:
        self._priv_raw = bytes(priv_raw)
        self._last_activity_mono = time.monotonic()
        self.replay_view.set_priv_key(self._priv_raw)
        self.camera_view.set_priv_key(self._priv_raw)
        self.root_stack.setCurrentIndex(1)
        self.reload_all()

    def _clear_private_key(self) -> None:
        self._priv_raw = None
        self.replay_view.set_priv_key(None)
        self.camera_view.set_priv_key(None)

    def lock(self) -> None:
        self._clear_private_key()
        self.auth_gate.refresh_state()
        self.root_stack.setCurrentWidget(self.auth_gate)

    def _check_idle_timeout(self) -> None:
        if self.root_stack.currentIndex() == 1 and self._priv_raw is not None:
            if time.monotonic() - self._last_activity_mono >= SESSION_TTL_SEC:
                self.lock()

    def switch_view(self, name: str) -> None:
        self._active_view = name
        idx_map = {"replay": 0, "alerts": 1, "camera": 2, "stats": 3}
        self.view_stack.setCurrentIndex(idx_map.get(name, 0))
        colors = get_theme_colors(self._theme)
        for key, btn in self._nav_btns.items():
            is_act = (key == name)
            btn.setProperty("active", "true" if is_act else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)
            svg_body = btn.property("svg_body") or ""
            btn.setIcon(make_svg_icon(svg_body, color="#FFFFFF" if is_act else colors["text_2"], size=16))

        if name == "alerts":
            self._mark_seen("alerts")
            self._load_alerts_view()
        elif name == "camera":
            self._mark_seen("camera")
            self._load_camera_view()

    def _mark_seen(self, kind: str, latest_ts: float = 0.0) -> None:
        val = max(
            self._alerts_seen_ts if kind == "alerts" else self._camera_seen_ts,
            float(latest_ts),
            time.time(),
        )
        db_path = get_data_paths()["db_path"]
        if kind == "alerts":
            self._alerts_seen_ts = val
            if "alerts" in self._nav_badges:
                self._nav_badges["alerts"].hide()
            save_seen_ts_to_db(db_path, "alerts_seen_ts", val)
        else:
            self._camera_seen_ts = val
            if "camera" in self._nav_badges:
                self._nav_badges["camera"].hide()
            save_seen_ts_to_db(db_path, "camera_seen_ts", val)

    def _poll_status_only(self) -> None:
        if self.root_stack.currentIndex() != 1 or self._priv_raw is None:
            return
        self._load_status(load_day_after=False)

    def reload_all(self) -> None:
        if self._priv_raw is None:
            return
        self._load_status(load_day_after=True)
        if self._active_view == "alerts":
            self._load_alerts_view()
        elif self._active_view == "camera":
            self._load_camera_view()

    def _load_status(self, load_day_after: bool = True) -> None:
        self._loading_gen += 1
        gen = self._loading_gen
        a_since = self._alerts_seen_ts
        c_since = self._camera_seen_ts

        def _work():
            paths = get_data_paths()
            auth = TwoTierVaultAuth(paths["data_dir"])
            daemon = _probe_daemon_health()
            total_bytes = compute_dir_size_bytes(paths["data_dir"])
            now_ts = time.time()
            today = datetime.date.today().strftime("%Y-%m-%d")

            days: List[str] = [today]
            frame_cnt = enc_cnt = cam_cnt = cam_unread = event_cnt = alert_24h = alerts_unread = 0
            today_active = 0.0
            sec_readable = False

            if paths["db_path"].is_file():
                conn = open_tracked_readonly_db(paths["db_path"])
                try:
                    day_rows = conn.execute(
                        """
                        SELECT day FROM (
                            SELECT DISTINCT day FROM frames
                            UNION
                            SELECT DISTINCT day FROM window_spans
                            UNION
                            SELECT DISTINCT day FROM events
                        ) ORDER BY day DESC
                        """
                    ).fetchall()
                    days = [str(r["day"]) for r in day_rows]
                    if today not in days:
                        days.insert(0, today)
                    frame_cnt = int(conn.execute("SELECT COUNT(*) AS c FROM frames").fetchone()["c"])
                    enc_cnt = int(conn.execute("SELECT COUNT(*) AS c FROM frames WHERE rel_path LIKE '%.jenc'").fetchone()["c"])
                    cam_cnt = int(conn.execute("SELECT COUNT(*) AS c FROM camera_photos").fetchone()["c"])
                    cam_unread = int(
                        conn.execute("SELECT COUNT(*) AS c FROM camera_photos WHERE ts > ?", (c_since,)).fetchone()["c"]
                    )
                    event_cnt = int(conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"])
                    cutoff_24h = now_ts - 86400
                    alert_24h = int(
                        conn.execute(
                            "SELECT COUNT(*) AS c FROM events WHERE ts >= ? AND severity IN ('warn','alert')",
                            (cutoff_24h,),
                        ).fetchone()["c"]
                    )
                    alerts_unread = int(
                        conn.execute(
                            "SELECT COUNT(*) AS c FROM events WHERE ts > ? AND severity IN ('warn','alert')",
                            (max(cutoff_24h, a_since),),
                        ).fetchone()["c"]
                    )
                    today_active = float(
                        conn.execute(
                            "SELECT COALESCE(SUM(end_ts - start_ts), 0) AS s FROM window_spans "
                            "WHERE day = ? AND is_idle = 0 AND is_locked = 0",
                            (today,),
                        ).fetchone()["s"]
                        or 0.0
                    )
                    sec_row = conn.execute("SELECT value FROM meta WHERE key = 'security_log_readable'").fetchone()
                    sec_readable = (sec_row["value"] == "1") if sec_row else False
                finally:
                    close_tracked_readonly_db(conn)

            return {
                "daemon": daemon,
                "vault_encrypted": auth.is_initialized(),
                "pin_armed": auth.is_pin_armed(),
                "encrypted_frames": enc_cnt,
                "total_bytes": total_bytes,
                "total_gb": round(total_bytes / (1024 ** 3), 3),
                "max_gb": paths["max_total_gb"],
                "days": days,
                "frame_count": frame_cnt,
                "camera_count": cam_cnt,
                "camera_unread": cam_unread,
                "event_count": event_cnt,
                "alerts_24h": alert_24h,
                "alerts_unread": alerts_unread,
                "today_active_sec": int(today_active),
                "security_log_readable": sec_readable,
            }

        def _done(st: Dict[str, Any]):
            self._status_snapshot = st
            daemon = st["daemon"]
            self.dot_live.setStyleSheet(
                f"background-color: {'#28CD41' if daemon['running'] else '#FF3B30'}; border-radius: 3.5px;"
            )
            self.lbl_daemon.setText(f"记录中 · {daemon['rss_mb']} MB" if daemon["running"] else "已停止记录")
            self._sync_recording_indicators(bool(daemon["running"]))

            max_gb = max(1.0, float(st["max_gb"]))
            total_gb = float(st["total_gb"])
            pct = min(100.0, (total_gb / max_gb) * 100.0)
            self.lbl_storage.setText(f"{total_gb:.2f} / {max_gb:.0f} GB")
            self.storage_bar.setValue(int(round(pct * 10)))

            if st["vault_encrypted"]:
                enc_txt = (
                    f"AES-256 ({st['encrypted_frames']}/{st['frame_count']})"
                    if st["pin_armed"]
                    else "深度锁定 · 仅限恢复密钥"
                )
            else:
                enc_txt = "等待初始化密钥"
            self.lbl_enc_state.setText(enc_txt)

            a_badge = self._nav_badges.get("alerts")
            if a_badge is not None:
                if st["alerts_unread"] > 0 and self._active_view != "alerts":
                    a_badge.setText(str(st["alerts_unread"]))
                    a_badge.show()
                else:
                    a_badge.hide()

            c_badge = self._nav_badges.get("camera")
            if c_badge is not None:
                if st["camera_unread"] > 0 and self._active_view != "camera":
                    c_badge.setText(str(st["camera_unread"]))
                    c_badge.show()
                else:
                    c_badge.hide()

            self.stats_view.set_today_active_sec(st["today_active_sec"])

            self._days = st["days"]
            prev = self._day
            self.cmb_day.blockSignals(True)
            self.cmb_day.clear()
            self.cmb_day.addItems(self._days)
            chosen = prev if (prev and prev in self._days) else (self._days[0] if self._days else "")
            if chosen:
                self.cmb_day.setCurrentText(chosen)
            self._day = chosen
            self.cmb_day.blockSignals(False)

            if load_day_after and self._day and gen == self._loading_gen:
                self._load_day(self._day)

        run_in_worker(_work, _done, parent=self)

    def _on_day_selected(self, day: str) -> None:
        if day and day != self._day:
            self._load_day(day)

    def _prev_day(self) -> None:
        if self._day in self._days:
            i = self._days.index(self._day)
            if i < len(self._days) - 1:
                self._load_day(self._days[i + 1])

    def _next_day(self) -> None:
        if self._day in self._days:
            i = self._days.index(self._day)
            if i > 0:
                self._load_day(self._days[i - 1])

    def _load_day(self, day: str, target_ts: Optional[float] = None) -> None:
        self._day = day
        self.cmb_day.blockSignals(True)
        self.cmb_day.setCurrentText(day)
        self.cmb_day.blockSignals(False)

        def _work():
            paths = get_data_paths()
            if not paths["db_path"].is_file():
                return {"frames": [], "events": [], "app_stats": [], "spans": []}
            conn = open_tracked_readonly_db(paths["db_path"])
            try:
                frames = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, ts, rel_path, size_bytes, width, height, exe_name, window_title, trigger "
                        "FROM frames WHERE day = ? ORDER BY ts ASC",
                        (day,),
                    ).fetchall()
                ]
                events = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, ts, category, event_type, severity, summary, detail "
                        "FROM events WHERE day = ? ORDER BY ts DESC LIMIT 2000",
                        (day,),
                    ).fetchall()
                ]
                app_stats = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT exe_name,
                               ROUND(SUM(end_ts - start_ts), 1) AS total_sec,
                               COUNT(*) AS switches
                        FROM window_spans
                        WHERE day = ? AND is_locked = 0 AND is_idle = 0 AND exe_name != ''
                        GROUP BY exe_name
                        ORDER BY total_sec DESC
                        LIMIT 20
                        """,
                        (day,),
                    ).fetchall()
                ]
                spans = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT start_ts, end_ts, exe_name, window_title, is_idle, is_locked "
                        "FROM window_spans WHERE day = ? ORDER BY start_ts DESC LIMIT 500",
                        (day,),
                    ).fetchall()
                ]
            finally:
                close_tracked_readonly_db(conn)
            return {"frames": frames, "events": events, "app_stats": app_stats, "spans": spans}

        def _done(data: Dict[str, Any]):
            self.replay_view.set_day_data(data["frames"], data["events"], target_ts=target_ts)
            self.stats_view.set_day_data(day, data["app_stats"], data["spans"])

        run_in_worker(_work, _done, parent=self)

    def _load_alerts_view(self) -> None:
        def _work():
            paths = get_data_paths()
            if not paths["db_path"].is_file():
                return {"alerts": [], "night_frames": []}
            cutoff = time.time() - 7 * 86400
            conn = open_tracked_readonly_db(paths["db_path"])
            try:
                alerts = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT id, ts, day, category, event_type, severity, summary, detail
                        FROM events
                        WHERE ts >= ?
                          AND (
                              severity IN ('warn', 'alert')
                              OR category IN ('usb', 'security')
                              OR event_type IN (
                                  'FILE_DELETED', 'FILE_MOVED', 'FILE_COPIED',
                                  'SYS_BOOT', 'SYS_WAKE', 'SYS_UNEXPECTED_SHUTDOWN',
                                  'DAEMON_UNEXPECTED_STOP', 'WEB_AUTH_FAIL', 'WEB_PIN_WIPED', 'WEB_MASTER_FAIL'
                              )
                          )
                        ORDER BY ts DESC
                        LIMIT 500
                        """,
                        (cutoff,),
                    ).fetchall()
                ]
                nights = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT id, ts, day, rel_path, exe_name, window_title, trigger
                        FROM frames
                        WHERE ts >= ? AND CAST(hour AS INTEGER) BETWEEN 0 AND 6
                        ORDER BY ts DESC
                        LIMIT 200
                        """,
                        (cutoff,),
                    ).fetchall()
                ]
            finally:
                close_tracked_readonly_db(conn)
            return {"alerts": alerts, "night_frames": nights}

        def _done(data: Dict[str, Any]):
            alerts = data["alerts"]
            self.alerts_view.set_data(alerts, data["night_frames"])
            max_ts = max((float(a.get("ts") or 0.0) for a in alerts), default=0.0)
            self._mark_seen("alerts", max_ts)

        run_in_worker(_work, _done, parent=self)

    def _load_camera_view(self) -> None:
        def _work():
            paths = get_data_paths()
            if not paths["db_path"].is_file():
                return {"photos": [], "settings": {}}
            from db import _sanitize_camera_settings
            cutoff = time.time() - 7 * 86400
            conn = open_tracked_readonly_db(paths["db_path"])
            try:
                photos = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT id, ts, day, rel_path, size_bytes, width, height, trigger, summary
                        FROM camera_photos
                        WHERE ts >= ?
                        ORDER BY ts DESC
                        LIMIT 200
                        """,
                        (cutoff,),
                    ).fetchall()
                ]
                meta_row = conn.execute(
                    "SELECT value FROM meta WHERE key = 'camera_settings'"
                ).fetchone()
                parsed_cfg = None
                if meta_row and meta_row["value"]:
                    try:
                        obj = json.loads(meta_row["value"])
                        if isinstance(obj, dict):
                            parsed_cfg = obj
                    except Exception:
                        parsed_cfg = None
                cfg = _sanitize_camera_settings(parsed_cfg)
            finally:
                close_tracked_readonly_db(conn)
            return {"photos": photos, "settings": cfg}

        def _done(data: Dict[str, Any]):
            photos = data["photos"]
            self.camera_view.update_settings_summary(data["settings"])
            self.camera_view.set_photos(photos)
            max_ts = max((float(p.get("ts") or 0.0) for p in photos), default=0.0)
            self._mark_seen("camera", max_ts)

        run_in_worker(_work, _done, parent=self)

    def jump_to(self, day: str, ts: float) -> None:
        self.switch_view("replay")
        if day and day != self._day:
            self._load_day(day, target_ts=ts)
        else:
            self.replay_view.jump_to_ts(ts)

    def open_search(self) -> None:
        if self.root_stack.currentIndex() != 1:
            return
        dlg = SpotlightSearchDialog(self)
        dlg.jumpToTimestamp.connect(self.jump_to)
        dlg.exec()

    def open_settings(self) -> None:
        if self.root_stack.currentIndex() != 1:
            return
        dlg = SettingsDialog(
            status_snapshot=self._status_snapshot,
            prepare_db_close_cb=self._prepare_for_purge,
            parent=self,
        )
        dlg.privKeyUpdated.connect(self._on_priv_key_updated)
        dlg.deepLocked.connect(self.lock)
        dlg.dataChanged.connect(self.reload_all)
        dlg.purgedAll.connect(self._on_purged_all)
        dlg.recordingToggled.connect(self._on_recording_toggled_from_dialog)
        dlg.exec()

    def _on_priv_key_updated(self, priv_raw: bytes) -> None:
        self._priv_raw = bytes(priv_raw)
        self.replay_view.set_priv_key(self._priv_raw)
        self.camera_view.set_priv_key(self._priv_raw)

    def _prepare_for_purge(self) -> None:
        self.replay_view.clear_cache()
        self.camera_view.clear_cache()
        close_all_gui_db_connections()

    def _on_purged_all(self) -> None:
        self._mark_seen("alerts", time.time())
        self._mark_seen("camera", time.time())
        self.reload_all()

    def _open_zoom(self, pixmap: QtGui.QPixmap) -> None:
        dlg = ZoomDialog(pixmap, parent=self)
        dlg.exec()
