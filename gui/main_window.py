"""Main native PySide6 desktop window orchestrating AuthGate, Sidebar, Topbar, 4 Views & Dialogs."""
from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import time
from typing import Any, Dict, List, Optional

import psutil
from PySide6 import QtCore, QtGui, QtWidgets

from auth import SESSION_TTL_SEC, TwoTierVaultAuth
import config
from db import _sanitize_camera_settings, _sanitize_retention_settings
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
from gui.chart_widget import compute_hourly_minutes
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

_INITIAL_EVENT_PAGE_SIZE = 80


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


def _compute_clipped_app_stats(day: str, spans: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Aggregate active per-app time clipped accurately to [day_start, day_end)."""
    if not day or not spans:
        return []
    try:
        base_dt = datetime.datetime.strptime(day, "%Y-%m-%d")
    except ValueError:
        return []
    day_start = base_dt.timestamp()
    day_end = (base_dt + datetime.timedelta(days=1)).timestamp()
    totals: Dict[str, float] = {}
    switches: Dict[str, int] = {}
    for sp in spans:
        if sp.get("is_idle") or sp.get("is_locked"):
            continue
        exe = str(sp.get("exe_name") or "").strip()
        if not exe:
            continue
        s = max(float(sp.get("start_ts", 0.0)), day_start)
        e = min(float(sp.get("end_ts", s)), day_end)
        if e <= s:
            continue
        totals[exe] = totals.get(exe, 0.0) + (e - s)
        switches[exe] = switches.get(exe, 0) + 1
    ranked = sorted(totals.items(), key=lambda kv: kv[1], reverse=True)[:20]
    return [
        {"exe_name": exe, "total_sec": round(sec, 1), "switches": switches.get(exe, 0)}
        for exe, sec in ranked
    ]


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

        # Split generation counters so status poll NEVER swallows day/alerts/camera/session ops
        self._session_gen: int = 0
        self._status_gen: int = 0
        self._day_gen: int = 0
        self._alerts_gen: int = 0
        self._camera_gen: int = 0
        self._rec_op_gen: int = 0
        self._rec_busy: bool = False
        self._pending_day_reload: bool = False
        self._open_dialogs: List[QtWidgets.QDialog] = []

        self._retention_days: int = int(config.DEFAULT_RETENTION_SETTINGS["retention_days"])
        self._max_total_gb: float = float(config.DEFAULT_RETENTION_SETTINGS["max_total_gb"])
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

        # Daemon status poll (every 12s while visible & unlocked)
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

    def changeEvent(self, event: QtCore.QEvent) -> None:
        super().changeEvent(event)
        if event.type() == QtCore.QEvent.Type.WindowStateChange:
            if not self.isMinimized() and self.isVisible():
                self._poll_status_only()

    def closeEvent(self, event: QtGui.QCloseEvent) -> None:
        if self._tray is not None and not self._force_quit:
            event.ignore()
            self.hide()
            return
        self._close_all_dialogs()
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

    def _register_dialog(self, dlg: QtWidgets.QDialog) -> None:
        self._open_dialogs.append(dlg)

        def _cleanup(_res: int = 0, ref: QtWidgets.QDialog = dlg) -> None:
            try:
                self._open_dialogs.remove(ref)
            except ValueError:
                pass
            ref.deleteLater()

        dlg.finished.connect(_cleanup)

    def _close_all_dialogs(self) -> None:
        """Close and release all open modal/child dialogs immediately on lock (R11)."""
        dialogs = list(self._open_dialogs)
        self._open_dialogs.clear()
        for dlg in dialogs:
            try:
                if hasattr(dlg, "clear_and_close"):
                    dlg.clear_and_close()
                else:
                    dlg.reject()
                dlg.deleteLater()
            except RuntimeError:
                pass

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
        self.lbl_storage_title = QtWidgets.QLabel(f"{self._retention_days} 天加密存储")
        self.lbl_storage_title.setStyleSheet("font-size: 12px; font-weight: 600;")
        self.lbl_storage = QtWidgets.QLabel(f"-- / {self._max_total_gb:g} GiB")
        self.lbl_storage.setObjectName("MonoLabel")
        self.lbl_storage.setStyleSheet("font-size: 11.5px;")
        st_top.addWidget(self.lbl_storage_title)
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

        self.btn_search = QtWidgets.QPushButton(f"  搜索近 {self._retention_days} 天窗口、文件或安全事件      Ctrl K")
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

        # Over-Cap / Low-Disk Guard Banner (hidden unless quota_paused is active)
        self.quota_banner = QtWidgets.QFrame()
        self.quota_banner.setStyleSheet(
            "background-color: rgba(255, 149, 0, 28); border-bottom: 1px solid rgba(255, 149, 0, 90);"
        )
        qbl = QtWidgets.QHBoxLayout(self.quota_banner)
        qbl.setContentsMargins(20, 7, 20, 7)
        qbl.setSpacing(10)
        self.lbl_quota_banner = QtWidgets.QLabel("")
        self.lbl_quota_banner.setStyleSheet("color: #C96A00; font-size: 12.5px; font-weight: 600;")
        self.lbl_quota_banner.setWordWrap(True)
        btn_quota_cfg = QtWidgets.QPushButton("调整轮替规则")
        btn_quota_cfg.setObjectName("PillButton")
        btn_quota_cfg.clicked.connect(self.open_settings)
        qbl.addWidget(self.lbl_quota_banner, 1)
        qbl.addWidget(btn_quota_cfg)
        self.quota_banner.hide()
        mcl.addWidget(self.quota_banner)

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
        return isinstance(
            fw,
            (
                QtWidgets.QLineEdit,
                QtWidgets.QTextEdit,
                QtWidgets.QPlainTextEdit,
                QtWidgets.QAbstractSpinBox,
                QtWidgets.QComboBox,
            ),
        )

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
        self._poll_status_only()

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
        """Non-blocking binary recording toggle (R01: never calls is_collector_running on GUI thread)."""
        if self._rec_busy:
            return
        self._rec_busy = True
        self._rec_op_gen += 1
        op_gen = self._rec_op_gen
        self.btn_rec_toggle.setEnabled(False)
        self.btn_rec_toggle.setText("正在确认状态...")
        if self._tray_act_toggle is not None:
            self._tray_act_toggle.setEnabled(False)

        def _work():
            currently_running = is_collector_running()
            target_on = not currently_running
            if target_on:
                ok = bool(start_collector_process())
                actual = True if ok else is_collector_running()
            else:
                ok = bool(stop_collector_process())
                actual = False if ok else is_collector_running()
            return (target_on, ok, actual)

        def _done(res):
            if op_gen != self._rec_op_gen:
                return
            self._rec_busy = False
            self.btn_rec_toggle.setEnabled(True)
            if self._tray_act_toggle is not None:
                self._tray_act_toggle.setEnabled(True)
            target_on, ok, actual = res
            self._user_stopped_recording = not actual
            self._sync_recording_indicators(bool(actual))
            self.dot_live.setStyleSheet(
                f"background-color: {'#28CD41' if actual else '#FF3B30'}; border-radius: 3.5px;"
            )
            if ok and actual == target_on:
                self.lbl_daemon.setText("记录中" if actual else "已停止记录")
            elif not target_on and actual:
                self.lbl_daemon.setText("停止失败：仍在运行")
                QtWidgets.QMessageBox.warning(
                    self,
                    "停止失败",
                    "未能确认后台采集进程退出，采集进程当前仍在运行，请稍后重试。",
                )
            else:
                self.lbl_daemon.setText("启动未能确认")
            if self._priv_raw is not None:
                self._load_status(load_day_after=False)

        def _err(err_txt: str):
            if op_gen != self._rec_op_gen:
                return
            self._rec_busy = False
            self.btn_rec_toggle.setEnabled(True)
            if self._tray_act_toggle is not None:
                self._tray_act_toggle.setEnabled(True)
            self._sync_recording_indicators(not self._user_stopped_recording)
            self.lbl_daemon.setText("状态切换失败")
            QtWidgets.QMessageBox.warning(self, "操作失败", err_txt.splitlines()[0])

        run_in_worker(_work, _done, _err, parent=self)

    def _on_recording_toggled_from_dialog(self, enabled: bool) -> None:
        self._user_stopped_recording = not enabled
        self._sync_recording_indicators(enabled)
        self.dot_live.setStyleSheet(
            f"background-color: {'#28CD41' if enabled else '#FF3B30'}; border-radius: 3.5px;"
        )
        self.lbl_daemon.setText("记录中" if enabled else "已停止记录")
        if self._priv_raw is not None:
            self._load_status(load_day_after=False)

    def ensure_collector_started(self) -> None:
        """Asynchronously start PCActivityAuditCollector if enabled (skipped in offscreen/pytest)."""
        if is_test_or_offscreen() or os.environ.get("PC_AUDIT_NO_AUTOSTART", "") == "1":
            return
        if self._user_stopped_recording:
            self._sync_recording_indicators(False)
            return

        def _work():
            if not is_recording_enabled():
                return False
            return bool(start_collector_process())

        def _done(running: bool):
            self._user_stopped_recording = not running
            self._sync_recording_indicators(bool(running))

        run_in_worker(_work, _done, parent=self)

    def toggle_theme(self) -> None:
        next_theme = "dark" if self._theme == "light" else "light"
        self._apply_theme(next_theme, persist=True)

    def _apply_theme(self, theme_name: str, persist: bool = True) -> None:
        self._theme = "dark" if theme_name == "dark" else "light"
        colors = get_theme_colors(self._theme)
        self.setStyleSheet(build_stylesheet(self._theme))
        apply_win32_titlebar_theme(self, self._theme == "dark")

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
        self._session_gen += 1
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
        """Immediately tear down decrypted views, open dialogs, private key, and async callbacks (R11)."""
        self._session_gen += 1
        self._status_gen += 1
        self._day_gen += 1
        self._alerts_gen += 1
        self._camera_gen += 1
        self._rec_op_gen += 1
        self._rec_busy = False
        self._pending_day_reload = False

        self._close_all_dialogs()
        self._clear_private_key()
        self.replay_view.clear_data()
        self.alerts_view.clear_data()
        self.camera_view.clear_data()
        self.stats_view.clear_data()
        self.quota_banner.hide()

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
        """Update seen timestamp immediately in UI and persist asynchronously without blocking GUI thread."""
        val = max(
            self._alerts_seen_ts if kind == "alerts" else self._camera_seen_ts,
            float(latest_ts),
            time.time(),
        )
        db_path = get_data_paths()["db_path"]
        key = "alerts_seen_ts" if kind == "alerts" else "camera_seen_ts"
        if kind == "alerts":
            self._alerts_seen_ts = val
            if "alerts" in self._nav_badges:
                self._nav_badges["alerts"].hide()
        else:
            self._camera_seen_ts = val
            if "camera" in self._nav_badges:
                self._nav_badges["camera"].hide()

        run_in_worker(lambda: save_seen_ts_to_db(db_path, key, val))

    def _poll_status_only(self) -> None:
        """Pause background polling when hidden in tray or minimized; never swallow day reloads."""
        if (
            self.root_stack.currentIndex() != 1
            or self._priv_raw is None
            or not self.isVisible()
            or self.isMinimized()
        ):
            return
        self._load_status(load_day_after=False, force_size_scan=False)

    def reload_all(self) -> None:
        if self._priv_raw is None:
            return
        self._load_status(load_day_after=True, force_size_scan=True)
        if self._active_view == "alerts":
            self._load_alerts_view()
        elif self._active_view == "camera":
            self._load_camera_view()

    def _load_status(self, load_day_after: bool = True, force_size_scan: bool = False) -> None:
        if load_day_after:
            self._pending_day_reload = True
        self._status_gen += 1
        sgen = self._status_gen
        session_gen = self._session_gen
        a_since = self._alerts_seen_ts
        c_since = self._camera_seen_ts

        def _work():
            paths = get_data_paths()
            auth = TwoTierVaultAuth(paths["data_dir"])
            daemon = _probe_daemon_health()
            now_ts = time.time()
            today = datetime.date.today().strftime("%Y-%m-%d")

            days: List[str] = [today]
            frame_cnt = enc_cnt = cam_cnt = cam_unread = event_cnt = alert_24h = alerts_unread = 0
            sec_readable = False
            cached_total_bytes: Optional[int] = None
            ret_cfg = _sanitize_retention_settings(None)
            quota_paused = False
            quota_msg = ""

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
                    meta_rows = conn.execute(
                        "SELECT key, value FROM meta WHERE key IN "
                        "('security_log_readable', 'total_bytes', 'retention_settings', 'quota_paused', 'quota_status_msg')"
                    ).fetchall()
                    meta_kv = {str(r["key"]): str(r["value"]) for r in meta_rows}
                    sec_readable = meta_kv.get("security_log_readable") == "1"
                    if "total_bytes" in meta_kv:
                        try:
                            cached_total_bytes = max(0, int(meta_kv["total_bytes"]))
                        except ValueError:
                            cached_total_bytes = None
                    if meta_kv.get("retention_settings"):
                        try:
                            obj = json.loads(meta_kv["retention_settings"])
                            if isinstance(obj, dict):
                                ret_cfg = _sanitize_retention_settings(obj)
                        except Exception:
                            pass
                    quota_paused = meta_kv.get("quota_paused", "0") == "1"
                    quota_msg = meta_kv.get("quota_status_msg", "")
                finally:
                    close_tracked_readonly_db(conn)

            # Avoid full data-dir scan on every 12s poll; reuse cached meta.total_bytes unless forced or missing
            if force_size_scan or cached_total_bytes is None:
                total_bytes = compute_dir_size_bytes(paths["data_dir"])
            else:
                total_bytes = cached_total_bytes

            return {
                "daemon": daemon,
                "vault_encrypted": auth.is_initialized(),
                "pin_armed": auth.is_pin_armed(),
                "encrypted_frames": enc_cnt,
                "total_bytes": total_bytes,
                "total_gb": round(total_bytes / (1024 ** 3), 3),
                "max_gb": float(ret_cfg["max_total_gb"]),
                "retention_days": int(ret_cfg["retention_days"]),
                "quota_paused": quota_paused,
                "quota_status_msg": quota_msg,
                "days": days,
                "frame_count": frame_cnt,
                "camera_count": cam_cnt,
                "camera_unread": cam_unread,
                "event_count": event_cnt,
                "alerts_24h": alert_24h,
                "alerts_unread": alerts_unread,
                "security_log_readable": sec_readable,
            }

        def _done(st: Dict[str, Any]):
            if session_gen != self._session_gen or sgen != self._status_gen:
                return
            self._status_snapshot = st
            self._retention_days = int(st.get("retention_days", 7))
            self._max_total_gb = float(st.get("max_gb", 20.0))

            daemon = st["daemon"]
            self.dot_live.setStyleSheet(
                f"background-color: {'#28CD41' if daemon['running'] else '#FF3B30'}; border-radius: 3.5px;"
            )
            self.lbl_daemon.setText(f"记录中 · {daemon['rss_mb']} MB" if daemon["running"] else "已停止记录")
            if not self._rec_busy:
                self._sync_recording_indicators(bool(daemon["running"]))

            max_gb = max(1.0, self._max_total_gb)
            total_gb = float(st["total_gb"])
            pct = min(100.0, (total_gb / max_gb) * 100.0)
            self.lbl_storage_title.setText(f"{self._retention_days} 天加密存储")
            self.lbl_storage.setText(f"{total_gb:.2f} / {max_gb:g} GiB")
            self.storage_bar.setValue(int(round(pct * 10)))
            self.btn_search.setText(f"  搜索近 {self._retention_days} 天窗口、文件或安全事件      Ctrl K")

            if st.get("quota_paused"):
                self.lbl_quota_banner.setText(
                    f"存储空间保护已触发：{st.get('quota_status_msg') or '已达容量上限或磁盘剩余空间不足，已暂停新增画面写入（文本事件仍继续记录）'}"
                )
                self.quota_banner.show()
            else:
                self.quota_banner.hide()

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

            if self._pending_day_reload:
                self._pending_day_reload = False
                if self._day:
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
        self._day_gen += 1
        dgen = self._day_gen
        session_gen = self._session_gen
        self.cmb_day.blockSignals(True)
        self.cmb_day.setCurrentText(day)
        self.cmb_day.blockSignals(False)

        def _work():
            paths = get_data_paths()
            if not paths["db_path"].is_file():
                return {
                    "frames": [],
                    "events": [],
                    "timeline_markers": [],
                    "total_events": 0,
                    "max_event_id": None,
                    "app_stats": [],
                    "table_spans": [],
                    "hourly_minutes": [0.0] * 24,
                    "active_sec": 0,
                }
            try:
                base_dt = datetime.datetime.strptime(day, "%Y-%m-%d")
                day_start = base_dt.timestamp()
                day_end = (base_dt + datetime.timedelta(days=1)).timestamp()
            except ValueError:
                day_start = 0.0
                day_end = 0.0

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
                meta_ev = conn.execute(
                    "SELECT COUNT(*) AS c, MAX(id) AS mx FROM events WHERE day = ?",
                    (day,),
                ).fetchone()
                total_events = int(meta_ev["c"]) if meta_ev else 0
                max_event_id = int(meta_ev["mx"]) if (meta_ev and meta_ev["mx"] is not None) else None

                # First keyset page only (80 rows) for instant render even on 20k+ event days
                events = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT id, ts, day, category, event_type, severity, summary, detail "
                        "FROM events WHERE day = ? ORDER BY ts DESC, id DESC LIMIT ?",
                        (day, _INITIAL_EVENT_PAGE_SIZE),
                    ).fetchall()
                ]
                timeline_markers = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT ts, severity FROM events "
                        "WHERE day = ? AND severity IN ('warn', 'alert') ORDER BY ts ASC",
                        (day,),
                    ).fetchall()
                ]
                # Full-day spans intersecting [day_start, day_end) for accurate R06a/R06b/R07 stats (no 500 cap)
                if day_end > day_start:
                    all_spans = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT start_ts, end_ts, exe_name, window_title, is_idle, is_locked "
                            "FROM window_spans WHERE end_ts > ? AND start_ts < ? ORDER BY start_ts DESC",
                            (day_start, day_end),
                        ).fetchall()
                    ]
                else:
                    all_spans = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT start_ts, end_ts, exe_name, window_title, is_idle, is_locked "
                            "FROM window_spans WHERE day = ? ORDER BY start_ts DESC",
                            (day,),
                        ).fetchall()
                    ]
            finally:
                close_tracked_readonly_db(conn)

            hourly_minutes, active_sec = compute_hourly_minutes(day, all_spans)
            app_stats = _compute_clipped_app_stats(day, all_spans)
            return {
                "frames": frames,
                "events": events,
                "timeline_markers": timeline_markers,
                "total_events": total_events,
                "max_event_id": max_event_id,
                "app_stats": app_stats,
                "table_spans": all_spans[:200],
                "hourly_minutes": hourly_minutes,
                "active_sec": int(round(active_sec)),
            }

        def _done(data: Dict[str, Any]):
            # R08 + R11: reject stale day loads after rapid day switching or vault lock
            if dgen != self._day_gen or session_gen != self._session_gen:
                return
            self.replay_view.set_day_data(
                data["frames"],
                data["events"],
                target_ts=target_ts,
                day=day,
                timeline_markers=data["timeline_markers"],
                total_events=data["total_events"],
                db_backed=True,
                max_event_id=data["max_event_id"],
            )
            self.stats_view.set_day_data(
                day,
                data["app_stats"],
                data["table_spans"],
                hourly_minutes=data["hourly_minutes"],
                active_sec=data["active_sec"],
            )

        run_in_worker(_work, _done, parent=self)

    def _load_alerts_view(self) -> None:
        self._alerts_gen += 1
        agen = self._alerts_gen
        session_gen = self._session_gen
        window_days = max(1, int(self._retention_days))

        def _work():
            paths = get_data_paths()
            if not paths["db_path"].is_file():
                return {"alerts": [], "night_frames": [], "totals": {}}
            cutoff = time.time() - window_days * 86400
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
                # R13 + R15: Full SQL COUNT(*) independent of list LIMIT 500 / 200
                totals = {
                    "unlock": int(
                        conn.execute(
                            "SELECT COUNT(*) AS c FROM events WHERE ts >= ? "
                            "AND event_type IN ('SCREEN_UNLOCK', 'SLEEP_RESUME', 'SEC_UNLOCK')",
                            (cutoff,),
                        ).fetchone()["c"]
                    ),
                    "logon_fail": int(
                        conn.execute(
                            "SELECT COUNT(*) AS c FROM events WHERE ts >= ? AND event_type = 'SEC_LOGON_FAIL'",
                            (cutoff,),
                        ).fetchone()["c"]
                    ),
                    "usb": int(
                        conn.execute(
                            "SELECT COUNT(*) AS c FROM events WHERE ts >= ? "
                            "AND event_type IN ('USB_MOUNT', 'USB_DEVICE_PLUG')",
                            (cutoff,),
                        ).fetchone()["c"]
                    ),
                    "file": int(
                        conn.execute(
                            "SELECT COUNT(*) AS c FROM events WHERE ts >= ? "
                            "AND event_type IN ('FILE_COPIED', 'FILE_DELETED', 'FILE_MOVED')",
                            (cutoff,),
                        ).fetchone()["c"]
                    ),
                    "night": int(
                        conn.execute(
                            "SELECT COUNT(*) AS c FROM frames WHERE ts >= ? AND CAST(hour AS INTEGER) BETWEEN 0 AND 6",
                            (cutoff,),
                        ).fetchone()["c"]
                    ),
                }
            finally:
                close_tracked_readonly_db(conn)
            return {"alerts": alerts, "night_frames": nights, "totals": totals}

        def _done(data: Dict[str, Any]):
            if agen != self._alerts_gen or session_gen != self._session_gen:
                return
            alerts = data["alerts"]
            self.alerts_view.set_data(alerts, data["night_frames"], totals=data["totals"])
            max_ts = max((float(a.get("ts") or 0.0) for a in alerts), default=0.0)
            self._mark_seen("alerts", max_ts)

        run_in_worker(_work, _done, parent=self)

    def _load_camera_view(self) -> None:
        self._camera_gen += 1
        cgen = self._camera_gen
        session_gen = self._session_gen
        window_days = max(1, int(self._retention_days))

        def _work():
            paths = get_data_paths()
            if not paths["db_path"].is_file():
                return {"photos": [], "settings": {}}
            cutoff = time.time() - window_days * 86400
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
            if cgen != self._camera_gen or session_gen != self._session_gen:
                return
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
        dlg = SpotlightSearchDialog(self, retention_days=self._retention_days)
        self._register_dialog(dlg)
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
        self._register_dialog(dlg)
        dlg.privKeyUpdated.connect(self._on_priv_key_updated)
        dlg.deepLocked.connect(self.lock)
        dlg.dataChanged.connect(self.reload_all)
        dlg.statusChanged.connect(lambda: self._load_status(load_day_after=False, force_size_scan=False))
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
        if self.root_stack.currentIndex() != 1 or self._priv_raw is None:
            return
        dlg = ZoomDialog(pixmap, parent=self)
        self._register_dialog(dlg)
        dlg.exec()
