"""Native dialogs: Spotlight Search (Ctrl+K), Fullscreen Zoom Viewer, and Security & Vault Settings."""
from __future__ import annotations

import json
import os
from pathlib import Path
import time
from typing import Any, Callable, Dict, List, Optional

from PySide6 import QtCore, QtGui, QtWidgets

from auth import TwoTierVaultAuth
import config
from db import AuditDB, _sanitize_camera_settings, _sanitize_privacy_settings, _sanitize_retention_settings
from gui import (
    close_all_gui_db_connections,
    close_tracked_readonly_db,
    escape_like,
    format_datetime,
    get_autostart_state,
    get_data_paths,
    is_collector_running,
    is_recording_enabled,
    log_audit_event,
    open_tracked_readonly_db,
    pipe_call,
    run_in_worker,
    set_autostart_enabled,
    start_collector_process,
    stop_collector_process,
)
from retention import compute_dir_size_bytes, enforce_retention


class ZoomDialog(QtWidgets.QDialog):
    """High-DPI aspect-preserving image zoom dialog (click or ESC to close; R11 lock-safe)."""

    def __init__(self, pixmap: QtGui.QPixmap, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("高清视图")
        self.setModal(True)
        self._source = pixmap
        self.setStyleSheet("background-color: #08080A;")

        screen = QtGui.QGuiApplication.primaryScreen()
        if screen is not None:
            geom = screen.availableGeometry()
            self.resize(int(geom.width() * 0.88), int(geom.height() * 0.88))
        else:
            self.resize(1180, 720)

        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(12, 12, 12, 12)
        self.lbl = QtWidgets.QLabel()
        self.lbl.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.lbl.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)
        lay.addWidget(self.lbl, 1)
        self._refresh_pixmap()

    def _refresh_pixmap(self) -> None:
        if self._source.isNull():
            self.lbl.clear()
            return
        sz = self.lbl.size()
        if sz.width() <= 10 or sz.height() <= 10:
            sz = self.size() - QtCore.QSize(24, 24)
        scaled = self._source.scaled(
            sz,
            QtCore.Qt.AspectRatioMode.KeepAspectRatio,
            QtCore.Qt.TransformationMode.SmoothTransformation,
        )
        self.lbl.setPixmap(scaled)

    def clear_and_close(self) -> None:
        """Immediately release decrypted pixmap from memory and close (R11)."""
        self._source = QtGui.QPixmap()
        self.lbl.clear()
        self.reject()

    def done(self, result: int) -> None:
        self._source = QtGui.QPixmap()
        self.lbl.clear()
        super().done(result)

    def resizeEvent(self, event: QtGui.QResizeEvent) -> None:
        super().resizeEvent(event)
        self._refresh_pixmap()

    def mousePressEvent(self, event: QtGui.QMouseEvent) -> None:
        self.accept()


class SpotlightSearchDialog(QtWidgets.QDialog):
    """Ctrl+K cross-retention search across events, frames, and window spans."""

    jumpToTimestamp = QtCore.Signal(str, float)

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None, retention_days: int = 7):
        super().__init__(parent)
        self._retention_days = max(1, min(365, int(retention_days)))
        self.setWindowTitle("全局检索 (Ctrl+K)")
        self.setModal(True)
        self.resize(660, 520)
        self._search_gen = 0
        self._build_ui()

    def _build_ui(self) -> None:
        vl = QtWidgets.QVBoxLayout(self)
        vl.setContentsMargins(18, 16, 18, 16)
        vl.setSpacing(12)

        top = QtWidgets.QHBoxLayout()
        self.edt_query = QtWidgets.QLineEdit()
        self.edt_query.setPlaceholderText(f"搜索近 {self._retention_days} 天应用、窗口标题、文件夹或文件记录...")
        self.btn_go = QtWidgets.QPushButton("检索")
        self.btn_go.setObjectName("PrimaryButton")
        # Prevent Enter in QLineEdit from firing BOTH returnPressed AND default button click
        self.btn_go.setAutoDefault(False)
        self.btn_go.setDefault(False)
        top.addWidget(self.edt_query, 1)
        top.addWidget(self.btn_go)
        vl.addLayout(top)

        self.results_list = QtWidgets.QListWidget()
        self.results_list.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        self.results_list.setVerticalScrollMode(QtWidgets.QAbstractItemView.ScrollMode.ScrollPerPixel)
        vl.addWidget(self.results_list, 1)

        self._show_placeholder()

        self.edt_query.returnPressed.connect(self.run_search)
        self.edt_query.textChanged.connect(self._on_query_changed)
        self.btn_go.clicked.connect(self.run_search)
        self.results_list.itemClicked.connect(self._on_item_clicked)

    def _show_placeholder(self) -> None:
        self.results_list.clear()
        it = QtWidgets.QListWidgetItem(
            f"输入关键词并按回车，检索近 {self._retention_days} 天精确时刻与画面"
        )
        it.setFlags(QtCore.Qt.ItemFlag.NoItemFlags)
        it.setTextAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.results_list.addItem(it)

    def _on_query_changed(self, text: str) -> None:
        # Invalidate any in-flight search immediately so stale results never overwrite cleared input
        self._search_gen += 1
        if not text.strip():
            self._show_placeholder()

    def clear_and_close(self) -> None:
        self._search_gen += 1
        self.edt_query.clear()
        self.results_list.clear()
        self.reject()

    def done(self, result: int) -> None:
        self._search_gen += 1
        self.edt_query.clear()
        self.results_list.clear()
        super().done(result)

    def showEvent(self, event: QtGui.QShowEvent) -> None:
        super().showEvent(event)
        self.edt_query.setFocus()
        self.edt_query.selectAll()

    def run_search(self) -> None:
        q = self.edt_query.text().strip()
        if not q:
            self._search_gen += 1
            self._show_placeholder()
            return
        self._search_gen += 1
        gen = self._search_gen
        days_window = self._retention_days
        self.results_list.clear()
        loading = QtWidgets.QListWidgetItem("正在检索...")
        loading.setFlags(QtCore.Qt.ItemFlag.NoItemFlags)
        self.results_list.addItem(loading)

        def _work():
            cutoff = time.time() - days_window * 86400
            escaped = escape_like(q)
            like = f"%{escaped}%"
            conn = open_tracked_readonly_db()
            try:
                ev = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT id, ts, day, category, event_type, severity, summary, detail
                        FROM events
                        WHERE ts >= ? AND (
                            summary LIKE ? ESCAPE '\\'
                            OR detail LIKE ? ESCAPE '\\'
                            OR event_type LIKE ? ESCAPE '\\'
                        )
                        ORDER BY ts DESC LIMIT 200
                        """,
                        (cutoff, like, like, like),
                    ).fetchall()
                ]
                fr = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT id, ts, day, rel_path, exe_name, window_title, trigger
                        FROM frames
                        WHERE ts >= ? AND (
                            exe_name LIKE ? ESCAPE '\\'
                            OR window_title LIKE ? ESCAPE '\\'
                            OR trigger LIKE ? ESCAPE '\\'
                        )
                        ORDER BY ts DESC LIMIT 200
                        """,
                        (cutoff, like, like, like),
                    ).fetchall()
                ]
                sp = [
                    dict(r)
                    for r in conn.execute(
                        """
                        SELECT start_ts, end_ts, day, exe_name, window_title
                        FROM window_spans
                        WHERE start_ts >= ? AND (
                            exe_name LIKE ? ESCAPE '\\'
                            OR window_title LIKE ? ESCAPE '\\'
                            OR exe_path LIKE ? ESCAPE '\\'
                        )
                        ORDER BY start_ts DESC LIMIT 200
                        """,
                        (cutoff, like, like, like),
                    ).fetchall()
                ]
            finally:
                close_tracked_readonly_db(conn)
            return {"events": ev, "frames": fr, "spans": sp}

        def _done(res: Dict[str, List[Dict[str, Any]]]):
            if gen != self._search_gen:
                return
            self.results_list.clear()
            ev = res["events"]
            fr = res["frames"]
            sp = res["spans"]
            if not ev and not fr and not sp:
                none_it = QtWidgets.QListWidgetItem("未找到匹配记录")
                none_it.setFlags(QtCore.Qt.ItemFlag.NoItemFlags)
                none_it.setTextAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
                self.results_list.addItem(none_it)
                return

            if ev:
                hdr = QtWidgets.QListWidgetItem(f"安全与文件事件 ({len(ev)})")
                hdr.setFlags(QtCore.Qt.ItemFlag.NoItemFlags)
                self.results_list.addItem(hdr)
                for e in ev:
                    it = QtWidgets.QListWidgetItem(
                        f"{format_datetime(float(e['ts']))}  [{e['event_type']}]  {e['summary']}"
                    )
                    it.setData(QtCore.Qt.ItemDataRole.UserRole, (str(e["day"]), float(e["ts"])))
                    self.results_list.addItem(it)

            if fr:
                hdr = QtWidgets.QListWidgetItem(f"屏幕记录 ({len(fr)})")
                hdr.setFlags(QtCore.Qt.ItemFlag.NoItemFlags)
                self.results_list.addItem(hdr)
                for f in fr:
                    it = QtWidgets.QListWidgetItem(
                        f"{format_datetime(float(f['ts']))}  [{f['exe_name']}]  {f['window_title']}"
                    )
                    it.setData(QtCore.Qt.ItemDataRole.UserRole, (str(f["day"]), float(f["ts"])))
                    self.results_list.addItem(it)

            if sp:
                hdr = QtWidgets.QListWidgetItem(f"窗口使用记录 ({len(sp)})")
                hdr.setFlags(QtCore.Qt.ItemFlag.NoItemFlags)
                self.results_list.addItem(hdr)
                for s in sp:
                    it = QtWidgets.QListWidgetItem(
                        f"{format_datetime(float(s['start_ts']))}  [{s['exe_name']}]  {s['window_title']}"
                    )
                    it.setData(QtCore.Qt.ItemDataRole.UserRole, (str(s["day"]), float(s["start_ts"])))
                    self.results_list.addItem(it)

        def _err(err_txt: str):
            if gen != self._search_gen:
                return
            self.results_list.clear()
            first_line = (err_txt or "").splitlines()[0] if err_txt else "未知错误"
            err_it = QtWidgets.QListWidgetItem(f"检索失败，请重试（{first_line}）")
            err_it.setFlags(QtCore.Qt.ItemFlag.NoItemFlags)
            err_it.setTextAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
            self.results_list.addItem(err_it)

        run_in_worker(_work, _done, _err, parent=self)

    def _on_item_clicked(self, item: QtWidgets.QListWidgetItem) -> None:
        payload = item.data(QtCore.Qt.ItemDataRole.UserRole)
        if payload and isinstance(payload, tuple):
            day, ts = payload
            self.jumpToTimestamp.emit(str(day), float(ts))
            self.accept()


class SettingsDialog(QtWidgets.QDialog):
    """Security, Privacy, Webcam Rules, Customizable Retention, Key Rotation, Deep Lock & Purge Dialog."""

    privKeyUpdated = QtCore.Signal(bytes)
    deepLocked = QtCore.Signal()
    dataChanged = QtCore.Signal()
    statusChanged = QtCore.Signal()
    purgedAll = QtCore.Signal()
    recordingToggled = QtCore.Signal(bool)
    runtimeTogglesReady = QtCore.Signal()

    def __init__(
        self,
        status_snapshot: Optional[Dict[str, Any]] = None,
        prepare_db_close_cb: Optional[Callable[[], None]] = None,
        parent: Optional[QtWidgets.QWidget] = None,
    ):
        super().__init__(parent)
        self.setWindowTitle("安全与系统设置")
        self.setModal(True)
        self.resize(540, 760)
        self._prepare_db_close_cb = prepare_db_close_cb
        self._idle_chips: List[tuple[float, QtWidgets.QPushButton]] = []
        self._cd_chips: List[tuple[int, QtWidgets.QPushButton]] = []
        self._ret_days_chips: List[tuple[int, QtWidgets.QPushButton]] = []
        self._ret_gb_chips: List[tuple[float, QtWidgets.QPushButton]] = []

        # Independent async state & generation guards (never overwrite user edits)
        self._loading_runtime_toggles: bool = True
        self._runtime_toggles_ready: bool = False
        self._rec_loaded: bool = False
        self._auto_loaded: bool = False
        self._user_edited_recording: bool = False
        self._user_edited_autostart: bool = False
        self._rec_load_gen: int = 0
        self._auto_load_gen: int = 0
        self._rec_op_gen: int = 0
        self._auto_op_gen: int = 0
        self._db_cfg_gen: int = 0
        self._cur_retention_days: int = int(config.DEFAULT_RETENTION_SETTINGS["retention_days"])
        self._cur_max_total_gb: float = float(config.DEFAULT_RETENTION_SETTINGS["max_total_gb"])

        self._build_ui()
        self.set_status_snapshot(status_snapshot or {})
        self._load_all_db_settings()
        self._load_recording_state()
        self._load_autostart_state()

    def _build_ui(self) -> None:
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)

        content = QtWidgets.QWidget()
        content.setObjectName("ScrollContent")
        cl = QtWidgets.QVBoxLayout(content)
        cl.setContentsMargins(20, 18, 20, 22)
        cl.setSpacing(12)

        top = QtWidgets.QHBoxLayout()
        hdr = QtWidgets.QLabel("安全与系统设置")
        hdr.setStyleSheet("font-size: 18px; font-weight: 700;")
        btn_close = QtWidgets.QPushButton("关闭")
        btn_close.setObjectName("PillButton")
        btn_close.clicked.connect(self.accept)
        top.addWidget(hdr)
        top.addStretch(1)
        top.addWidget(btn_close)
        cl.addLayout(top)

        # 0. Binary Recording, Auto-Start & Privacy Skip
        lbl_rec = QtWidgets.QLabel("记录、启动与隐私避让")
        lbl_rec.setObjectName("SectionLabel")
        cl.addWidget(lbl_rec)

        rec_card = QtWidgets.QFrame()
        rec_card.setObjectName("SettingsCard")
        recl = QtWidgets.QVBoxLayout(rec_card)
        recl.setContentsMargins(15, 14, 15, 14)
        recl.setSpacing(8)
        self.chk_recording = QtWidgets.QCheckBox("后台记录：正在检测状态...")
        self.chk_recording.setChecked(True)
        self.chk_recording.setEnabled(False)
        self.chk_autostart = QtWidgets.QCheckBox("开机自动静默启动（正在查询计划任务...）")
        self.chk_autostart.setChecked(False)
        self.chk_autostart.setEnabled(False)
        self.chk_skip_private_browser = QtWidgets.QCheckBox("无痕 / InPrivate 浏览器窗口自动跳过截屏")
        self.chk_skip_private_browser.setChecked(True)
        self.chk_skip_private_browser.setEnabled(False)
        lbl_priv_hint = QtWidgets.QLabel(
            "开启后，任意显示器上存在可见的无痕/隐私浏览窗口时自动跳过截屏；密码管理器与网银窗口始终强制跳过。"
        )
        lbl_priv_hint.setObjectName("MutedLabel")
        lbl_priv_hint.setWordWrap(True)
        self.lbl_rec_msg = QtWidgets.QLabel("")
        self.lbl_rec_msg.setObjectName("MutedLabel")
        self.lbl_rec_msg.setWordWrap(True)
        recl.addWidget(self.chk_recording)
        recl.addWidget(self.chk_autostart)
        recl.addWidget(self.chk_skip_private_browser)
        recl.addWidget(lbl_priv_hint)
        recl.addWidget(self.lbl_rec_msg)
        cl.addWidget(rec_card)

        # 1. Storage Rotation & Capacity Settings (NEW v3 FEATURE)
        lbl_run = QtWidgets.QLabel("存储轮替与运行状态")
        lbl_run.setObjectName("SectionLabel")
        cl.addWidget(lbl_run)

        run_card = QtWidgets.QFrame()
        run_card.setObjectName("SettingsCard")
        rl = QtWidgets.QVBoxLayout(run_card)
        rl.setContentsMargins(15, 14, 15, 14)
        rl.setSpacing(9)

        self.lbl_meta_info = QtWidgets.QLabel("正在加载运行状态...")
        self.lbl_meta_info.setObjectName("MutedLabel")
        self.lbl_meta_info.setWordWrap(True)
        rl.addWidget(self.lbl_meta_info)

        self.lbl_quota_warn = QtWidgets.QLabel("")
        self.lbl_quota_warn.setObjectName("ErrorLabel")
        self.lbl_quota_warn.setWordWrap(True)
        self.lbl_quota_warn.hide()
        rl.addWidget(self.lbl_quota_warn)

        row_days = QtWidgets.QHBoxLayout()
        row_days.addWidget(QtWidgets.QLabel("记录保留天数（1–365 天）"), 1)
        self.spin_ret_days = QtWidgets.QSpinBox()
        self.spin_ret_days.setRange(1, 365)
        self.spin_ret_days.setSingleStep(1)
        self.spin_ret_days.setValue(self._cur_retention_days)
        self.spin_ret_days.setSuffix(" 天")
        self.spin_ret_days.setFixedWidth(104)
        row_days.addWidget(self.spin_ret_days)
        rl.addLayout(row_days)

        days_chip_row = QtWidgets.QHBoxLayout()
        days_chip_row.setSpacing(6)
        for val, lbl in ((3, "3天"), (7, "7天"), (14, "14天"), (30, "30天"), (90, "90天")):
            b = QtWidgets.QPushButton(lbl)
            b.setObjectName("ChipButton")
            b.clicked.connect(lambda _=False, v=val: self.spin_ret_days.setValue(v))
            self._ret_days_chips.append((val, b))
            days_chip_row.addWidget(b)
        days_chip_row.addStretch(1)
        rl.addLayout(days_chip_row)

        row_gb = QtWidgets.QHBoxLayout()
        row_gb.addWidget(QtWidgets.QLabel("总容量上限（1–500 GiB）"), 1)
        self.spin_ret_gb = QtWidgets.QDoubleSpinBox()
        self.spin_ret_gb.setRange(1.0, 500.0)
        self.spin_ret_gb.setSingleStep(1.0)
        self.spin_ret_gb.setDecimals(1)
        self.spin_ret_gb.setValue(self._cur_max_total_gb)
        self.spin_ret_gb.setSuffix(" GiB")
        self.spin_ret_gb.setFixedWidth(104)
        row_gb.addWidget(self.spin_ret_gb)
        rl.addLayout(row_gb)

        gb_chip_row = QtWidgets.QHBoxLayout()
        gb_chip_row.setSpacing(6)
        for val, lbl in ((5.0, "5 GiB"), (10.0, "10 GiB"), (20.0, "20 GiB"), (50.0, "50 GiB"), (100.0, "100 GiB")):
            b = QtWidgets.QPushButton(lbl)
            b.setObjectName("ChipButton")
            b.clicked.connect(lambda _=False, v=val: self.spin_ret_gb.setValue(v))
            self._ret_gb_chips.append((val, b))
            gb_chip_row.addWidget(b)
        gb_chip_row.addStretch(1)
        rl.addLayout(gb_chip_row)

        ret_hint = QtWidgets.QLabel(
            "按二进制 GiB（1 GiB = 1024 MiB）核算，占用达上限 95% 时自动清理最旧时段至 88%；"
            "若清理后仍超上限或磁盘剩余不足 2 GiB，将暂停新增画面写入并保留文本事件。"
        )
        ret_hint.setObjectName("MutedLabel")
        ret_hint.setWordWrap(True)
        rl.addWidget(ret_hint)

        self.lbl_ret_msg = QtWidgets.QLabel("")
        self.lbl_ret_msg.setObjectName("SuccessLabel")
        self.lbl_ret_msg.setWordWrap(True)
        rl.addWidget(self.lbl_ret_msg)

        ret_btns = QtWidgets.QHBoxLayout()
        self.btn_save_retention = QtWidgets.QPushButton("保存轮替规则")
        self.btn_save_retention.setObjectName("PrimaryButton")
        self.btn_save_retention.setEnabled(False)
        self.btn_prune_now = QtWidgets.QPushButton(self._prune_button_label())
        self.btn_prune_now.setObjectName("PillButton")
        ret_btns.addWidget(self.btn_save_retention, 1)
        ret_btns.addWidget(self.btn_prune_now)
        rl.addLayout(ret_btns)
        cl.addWidget(run_card)

        # 2. Webcam settings
        lbl_cam = QtWidgets.QLabel("摄像头抓拍规则")
        lbl_cam.setObjectName("SectionLabel")
        cl.addWidget(lbl_cam)

        cam_card = QtWidgets.QFrame()
        cam_card.setObjectName("SettingsCard")
        caml = QtWidgets.QVBoxLayout(cam_card)
        caml.setContentsMargins(15, 14, 15, 14)
        caml.setSpacing(9)

        self.chk_cam_enabled = QtWidgets.QCheckBox("启用摄像头异常抓拍（仅内存加密，视频通话时自动避让）")
        self.chk_cam_enabled.setChecked(True)
        caml.addWidget(self.chk_cam_enabled)

        row_idle = QtWidgets.QHBoxLayout()
        row_idle.addWidget(QtWidgets.QLabel("无操作静置阈值（分钟，0.5–240）"), 1)
        self.spin_idle_min = QtWidgets.QDoubleSpinBox()
        self.spin_idle_min.setRange(0.5, 240.0)
        self.spin_idle_min.setSingleStep(0.5)
        self.spin_idle_min.setDecimals(1)
        self.spin_idle_min.setValue(10.0)
        self.spin_idle_min.setFixedWidth(92)
        row_idle.addWidget(self.spin_idle_min)
        caml.addLayout(row_idle)

        idle_chip_row = QtWidgets.QHBoxLayout()
        idle_chip_row.setSpacing(6)
        for val, lbl in ((0.5, "30秒"), (3.0, "3分"), (5.0, "5分"), (10.0, "10分"), (15.0, "15分"), (30.0, "30分")):
            b = QtWidgets.QPushButton(lbl)
            b.setObjectName("ChipButton")
            b.clicked.connect(lambda _=False, v=val: self.spin_idle_min.setValue(v))
            self._idle_chips.append((val, b))
            idle_chip_row.addWidget(b)
        idle_chip_row.addStretch(1)
        caml.addLayout(idle_chip_row)

        row_cd = QtWidgets.QHBoxLayout()
        row_cd.addWidget(QtWidgets.QLabel("防连拍冷却时间（秒，10–3600）"), 1)
        self.spin_cd_sec = QtWidgets.QSpinBox()
        self.spin_cd_sec.setRange(10, 3600)
        self.spin_cd_sec.setSingleStep(10)
        self.spin_cd_sec.setValue(180)
        self.spin_cd_sec.setFixedWidth(92)
        row_cd.addWidget(self.spin_cd_sec)
        caml.addLayout(row_cd)

        cd_chip_row = QtWidgets.QHBoxLayout()
        cd_chip_row.setSpacing(6)
        for val, lbl in ((30, "30秒"), (60, "1分"), (180, "3分"), (300, "5分"), (600, "10分")):
            b = QtWidgets.QPushButton(lbl)
            b.setObjectName("ChipButton")
            b.clicked.connect(lambda _=False, v=val: self.spin_cd_sec.setValue(v))
            self._cd_chips.append((val, b))
            cd_chip_row.addWidget(b)
        cd_chip_row.addStretch(1)
        caml.addLayout(cd_chip_row)

        row_lock = QtWidgets.QHBoxLayout()
        row_lock.addWidget(QtWidgets.QLabel("锁屏触发最小时长（秒，0 表示每次解锁均触发）"), 1)
        self.spin_lock_sec = QtWidgets.QSpinBox()
        self.spin_lock_sec.setRange(0, 3600)
        self.spin_lock_sec.setSingleStep(10)
        self.spin_lock_sec.setValue(180)
        self.spin_lock_sec.setFixedWidth(92)
        row_lock.addWidget(self.spin_lock_sec)
        caml.addLayout(row_lock)

        self.chk_on_idle = QtWidgets.QCheckBox("长时静置后恢复操作时触发")
        self.chk_on_unlock = QtWidgets.QCheckBox("锁屏解锁或休眠唤醒时触发")
        self.chk_on_usb = QtWidgets.QCheckBox("接入 U 盘、移动硬盘或手机时触发")
        self.chk_on_fuse = QtWidgets.QCheckBox("快捷密码输错 5 次触发")
        for chk in (self.chk_on_idle, self.chk_on_unlock, self.chk_on_usb, self.chk_on_fuse):
            chk.setChecked(True)
            caml.addWidget(chk)

        self.lbl_cam_msg = QtWidgets.QLabel("")
        self.lbl_cam_msg.setObjectName("SuccessLabel")
        self.lbl_cam_msg.setWordWrap(True)
        caml.addWidget(self.lbl_cam_msg)

        cam_btns = QtWidgets.QHBoxLayout()
        self.btn_save_cam = QtWidgets.QPushButton("保存抓拍规则")
        self.btn_save_cam.setObjectName("PrimaryButton")
        self.btn_save_cam.setEnabled(False)
        self.btn_test_cam = QtWidgets.QPushButton("立即抓拍测试")
        self.btn_test_cam.setObjectName("PillButton")
        cam_btns.addWidget(self.btn_save_cam, 1)
        cam_btns.addWidget(self.btn_test_cam)
        caml.addLayout(cam_btns)
        cl.addWidget(cam_card)

        # 3. Two-Tier Keys
        lbl_keys = QtWidgets.QLabel("双层密钥管理")
        lbl_keys.setObjectName("SectionLabel")
        cl.addWidget(lbl_keys)

        key_card = QtWidgets.QFrame()
        key_card.setObjectName("SettingsCard")
        kl = QtWidgets.QVBoxLayout(key_card)
        kl.setContentsMargins(15, 14, 15, 14)
        kl.setSpacing(8)
        kdesc = QtWidgets.QLabel("修改 4 位快捷密码或轮换恢复主密钥均须验证当前恢复主密钥，历史加密记录保持无缝兼容。")
        kdesc.setObjectName("MutedLabel")
        kdesc.setWordWrap(True)
        self.edt_km_old = QtWidgets.QLineEdit()
        self.edt_km_old.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.edt_km_old.setPlaceholderText("当前恢复主密钥（必填）")
        self.edt_km_pin = QtWidgets.QLineEdit()
        self.edt_km_pin.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.edt_km_pin.setMaxLength(4)
        self.edt_km_pin.setValidator(QtGui.QRegularExpressionValidator(QtCore.QRegularExpression(r"\d{0,4}")))
        self.edt_km_pin.setPlaceholderText("新 4 位快捷 PIN（选填）")
        self.edt_km_new = QtWidgets.QLineEdit()
        self.edt_km_new.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.edt_km_new.setPlaceholderText("新恢复主密钥，至少 12 位（仅轮换时填写）")
        self.lbl_km_err = QtWidgets.QLabel("")
        self.lbl_km_err.setObjectName("ErrorLabel")
        self.lbl_km_err.setWordWrap(True)
        self.btn_save_keys = QtWidgets.QPushButton("更新密钥配置")
        self.btn_save_keys.setObjectName("PrimaryButton")
        kl.addWidget(kdesc)
        kl.addWidget(self.edt_km_old)
        kl.addWidget(self.edt_km_pin)
        kl.addWidget(self.edt_km_new)
        kl.addWidget(self.lbl_km_err)
        kl.addWidget(self.btn_save_keys)
        cl.addWidget(key_card)

        # 4. Deep Lock
        lbl_dl = QtWidgets.QLabel("最高警戒锁定")
        lbl_dl.setObjectName("SectionLabel")
        cl.addWidget(lbl_dl)

        dl_card = QtWidgets.QFrame()
        dl_card.setObjectName("SettingsCard")
        dll = QtWidgets.QVBoxLayout(dl_card)
        dll.setContentsMargins(15, 14, 15, 14)
        dll.setSpacing(8)
        dldesc = QtWidgets.QLabel("启用「深度锁定」后将立即清除 4 位快捷 PIN 缓存，下次访问须输入恢复主密钥解锁（后台采集仍保持公钥加密）。")
        dldesc.setObjectName("MutedLabel")
        dldesc.setWordWrap(True)
        self.btn_deep_lock = QtWidgets.QPushButton("启用深度锁定")
        self.btn_deep_lock.setObjectName("PillButton")
        self.btn_deep_lock.setStyleSheet("color: #FF9500; border-color: rgba(255,149,0,110);")
        dll.addWidget(dldesc)
        dll.addWidget(self.btn_deep_lock)
        cl.addWidget(dl_card)

        # 5. Danger Zone (purge_all)
        lbl_dz = QtWidgets.QLabel("数据清理")
        lbl_dz.setObjectName("SectionLabel")
        lbl_dz.setStyleSheet("color: #FF3B30;")
        cl.addWidget(lbl_dz)

        dz_card = QtWidgets.QFrame()
        dz_card.setObjectName("SettingsCard")
        dz_card.setStyleSheet("QFrame#SettingsCard { border-color: rgba(255,59,48,90); }")
        dzl = QtWidgets.QVBoxLayout(dz_card)
        dzl.setContentsMargins(15, 14, 15, 14)
        dzl.setSpacing(8)
        dzdesc = QtWidgets.QLabel("永久清除全部加密截屏、审计数据库（执行 VACUUM 物理擦除）及镜像日志，同时保留加密密钥。")
        dzdesc.setObjectName("MutedLabel")
        dzdesc.setWordWrap(True)
        self.edt_purge_master = QtWidgets.QLineEdit()
        self.edt_purge_master.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.edt_purge_master.setPlaceholderText("输入恢复主密钥以授权清空")
        self.lbl_purge_err = QtWidgets.QLabel("")
        self.lbl_purge_err.setObjectName("ErrorLabel")
        self.lbl_purge_err.setWordWrap(True)
        self.btn_purge_all = QtWidgets.QPushButton("清空全部审计数据")
        self.btn_purge_all.setObjectName("SoftDangerButton")
        dzl.addWidget(dzdesc)
        dzl.addWidget(self.edt_purge_master)
        dzl.addWidget(self.lbl_purge_err)
        dzl.addWidget(self.btn_purge_all)
        cl.addWidget(dz_card)

        scroll.setWidget(content)
        outer.addWidget(scroll)

        # Wiring
        self.chk_recording.toggled.connect(self._on_recording_toggled)
        self.chk_autostart.toggled.connect(self._on_autostart_toggled)
        self.chk_skip_private_browser.toggled.connect(self._on_privacy_toggled)
        self.spin_ret_days.valueChanged.connect(lambda _v: self._sync_chip_highlights())
        self.spin_ret_gb.valueChanged.connect(lambda _v: self._sync_chip_highlights())
        self.spin_idle_min.valueChanged.connect(lambda _v: self._sync_chip_highlights())
        self.spin_cd_sec.valueChanged.connect(lambda _v: self._sync_chip_highlights())
        self.btn_save_retention.clicked.connect(self._on_save_retention_settings)
        self.btn_prune_now.clicked.connect(self._on_prune_now)
        self.btn_save_cam.clicked.connect(self._on_save_camera_settings)
        self.btn_test_cam.clicked.connect(self._on_test_camera)
        self.btn_save_keys.clicked.connect(self._on_save_keys)
        self.btn_deep_lock.clicked.connect(self._on_deep_lock)
        self.btn_purge_all.clicked.connect(self._on_purge_all)
        self._sync_chip_highlights()

    def _prune_button_label(self) -> str:
        return f"立即执行 {self._cur_retention_days} 天 / {self._cur_max_total_gb:g} GiB 整理"

    def clear_and_close(self) -> None:
        """Clear sensitive inputs and invalidate async callbacks on lock (R11)."""
        self._rec_load_gen += 1
        self._auto_load_gen += 1
        self._rec_op_gen += 1
        self._auto_op_gen += 1
        self._db_cfg_gen += 1
        self.edt_km_old.clear()
        self.edt_km_pin.clear()
        self.edt_km_new.clear()
        self.edt_purge_master.clear()
        self.reject()

    def done(self, result: int) -> None:
        self._rec_load_gen += 1
        self._auto_load_gen += 1
        self._rec_op_gen += 1
        self._auto_op_gen += 1
        self._db_cfg_gen += 1
        self.edt_km_old.clear()
        self.edt_km_pin.clear()
        self.edt_km_new.clear()
        self.edt_purge_master.clear()
        super().done(result)

    def _sync_chip_highlights(self) -> None:
        rd = self.spin_ret_days.value()
        for val, b in self._ret_days_chips:
            b.setProperty("active", "true" if rd == val else "false")
            b.style().unpolish(b)
            b.style().polish(b)
        rg = round(self.spin_ret_gb.value(), 1)
        for val, b in self._ret_gb_chips:
            b.setProperty("active", "true" if abs(rg - val) < 0.05 else "false")
            b.style().unpolish(b)
            b.style().polish(b)
        iv = round(self.spin_idle_min.value(), 1)
        for val, b in self._idle_chips:
            b.setProperty("active", "true" if abs(iv - val) < 0.05 else "false")
            b.style().unpolish(b)
            b.style().polish(b)
        cv = self.spin_cd_sec.value()
        for val, b in self._cd_chips:
            b.setProperty("active", "true" if cv == val else "false")
            b.style().unpolish(b)
            b.style().polish(b)

    def set_status_snapshot(self, st: Dict[str, Any]) -> None:
        if not st:
            self.lbl_meta_info.setText("正在加载运行状态...")
            return
        daemon = st.get("daemon") or {}
        self.lbl_meta_info.setText(
            f"后台进程 PID {daemon.get('pid') or '--'} · 内存 {daemon.get('rss_mb', 0)} MB · "
            f"屏幕 {st.get('frame_count', 0)} 帧（已加密 {st.get('encrypted_frames', 0)}）· "
            f"摄像头抓拍 {st.get('camera_count', 0)} 项 · "
            f"安全日志 4625：{'已连接' if st.get('security_log_readable') else '未授权'}"
        )
        if st.get("quota_paused"):
            msg = str(st.get("quota_status_msg") or "已达容量上限或磁盘空间不足，已暂停新增画面写入")
            self.lbl_quota_warn.setText(f"存储保护已触发：{msg}")
            self.lbl_quota_warn.show()
        else:
            self.lbl_quota_warn.hide()

    def _load_all_db_settings(self) -> None:
        """Read camera, retention, privacy, and quota status from a single read-only SQLite handle."""
        self._db_cfg_gen += 1
        gen = self._db_cfg_gen

        def _work():
            db_path = get_data_paths()["db_path"]
            cam_parsed = None
            ret_parsed = None
            priv_parsed = None
            quota_paused = False
            quota_msg = ""
            if db_path.is_file():
                conn = open_tracked_readonly_db(db_path)
                try:
                    rows = conn.execute(
                        "SELECT key, value FROM meta WHERE key IN "
                        "('camera_settings', 'retention_settings', 'privacy_settings', 'quota_paused', 'quota_status_msg')"
                    ).fetchall()
                    kv = {str(r["key"]): str(r["value"]) for r in rows}
                    for k, target in (("camera_settings", "cam"), ("retention_settings", "ret"), ("privacy_settings", "priv")):
                        raw = kv.get(k, "")
                        if raw:
                            try:
                                obj = json.loads(raw)
                                if isinstance(obj, dict):
                                    if target == "cam":
                                        cam_parsed = obj
                                    elif target == "ret":
                                        ret_parsed = obj
                                    else:
                                        priv_parsed = obj
                            except Exception:
                                pass
                    quota_paused = kv.get("quota_paused", "0") == "1"
                    quota_msg = kv.get("quota_status_msg", "")
                finally:
                    close_tracked_readonly_db(conn)
            return {
                "camera": _sanitize_camera_settings(cam_parsed),
                "retention": _sanitize_retention_settings(ret_parsed),
                "privacy": _sanitize_privacy_settings(priv_parsed),
                "quota_paused": quota_paused,
                "quota_status_msg": quota_msg,
            }

        def _done(data: Dict[str, Any]):
            if gen != self._db_cfg_gen:
                return
            cfg = data["camera"]
            self.chk_cam_enabled.setChecked(bool(cfg.get("enabled", True)))
            self.spin_idle_min.setValue(float(cfg.get("idle_threshold_min", 10)))
            self.spin_cd_sec.setValue(int(cfg.get("cooldown_sec", 180)))
            self.spin_lock_sec.setValue(int(cfg.get("lock_min_sec", 180)))
            self.chk_on_idle.setChecked(bool(cfg.get("on_idle_resume", True)))
            self.chk_on_unlock.setChecked(bool(cfg.get("on_unlock_wake", True)))
            self.chk_on_usb.setChecked(bool(cfg.get("on_usb", True)))
            self.chk_on_fuse.setChecked(bool(cfg.get("on_pin_fuse", True)))

            rcfg = data["retention"]
            self._cur_retention_days = int(rcfg["retention_days"])
            self._cur_max_total_gb = float(rcfg["max_total_gb"])
            self.spin_ret_days.setValue(self._cur_retention_days)
            self.spin_ret_gb.setValue(self._cur_max_total_gb)
            self.btn_prune_now.setText(self._prune_button_label())

            pcfg = data["privacy"]
            with QtCore.QSignalBlocker(self.chk_skip_private_browser):
                self.chk_skip_private_browser.setChecked(bool(pcfg.get("skip_private_browser", True)))
            self.chk_skip_private_browser.setEnabled(True)

            if data["quota_paused"]:
                self.lbl_quota_warn.setText(
                    f"存储保护已触发：{data['quota_status_msg'] or '容量已达上限，已暂停新增画面写入'}"
                )
                self.lbl_quota_warn.show()
            else:
                self.lbl_quota_warn.hide()

            self.btn_save_cam.setEnabled(True)
            self.btn_save_retention.setEnabled(True)
            self._sync_chip_highlights()

        def _err(_msg: str):
            if gen != self._db_cfg_gen:
                return
            self.btn_save_cam.setEnabled(True)
            self.btn_save_retention.setEnabled(True)
            self.chk_skip_private_browser.setEnabled(True)

        run_in_worker(_work, _done, _err, parent=self)

    def _check_runtime_toggles_ready(self) -> None:
        if self._rec_loaded and self._auto_loaded and not self._runtime_toggles_ready:
            self._loading_runtime_toggles = False
            self._runtime_toggles_ready = True
            self.runtimeTogglesReady.emit()

    def _load_recording_state(self) -> None:
        """Fast independent probe for collector runtime state (never waits on schtasks)."""
        self._rec_load_gen += 1
        gen = self._rec_load_gen

        def _work():
            running = is_collector_running()
            rec_cfg = is_recording_enabled()
            return (bool(running), bool(rec_cfg))

        def _done(res):
            self._rec_loaded = True
            if gen == self._rec_load_gen and not self._user_edited_recording:
                running, rec_cfg = res
                with QtCore.QSignalBlocker(self.chk_recording):
                    self.chk_recording.setChecked(running)
                if running:
                    self.chk_recording.setText("后台记录：已开启（取消勾选将停止后台采集）")
                elif not rec_cfg:
                    self.chk_recording.setText("后台记录：已停止（当前未进行后台采集）")
                else:
                    self.chk_recording.setText("后台记录：未运行（配置为开启，但后台进程未运行）")
                self.chk_recording.setEnabled(True)
            self._check_runtime_toggles_ready()

        def _err(_msg: str):
            self._rec_loaded = True
            if gen == self._rec_load_gen and not self._user_edited_recording:
                self.chk_recording.setText("后台记录：状态检测失败，可手动切换重试")
                self.chk_recording.setEnabled(True)
            self._check_runtime_toggles_ready()

        run_in_worker(_work, _done, _err, parent=self)

    def _load_autostart_state(self) -> None:
        """Independent probe for Windows Scheduled Task autostart state (distinguishes None=unknown)."""
        self._auto_load_gen += 1
        gen = self._auto_load_gen

        def _work():
            return get_autostart_state()

        def _done(res):
            self._auto_loaded = True
            if gen == self._auto_load_gen and not self._user_edited_autostart:
                state, detail = res
                with QtCore.QSignalBlocker(self.chk_autostart):
                    self.chk_autostart.setChecked(bool(state) if state is not None else False)
                if state is None:
                    self.chk_autostart.setText(f"开机自动静默启动（状态未知：{detail}）")
                else:
                    self.chk_autostart.setText("开机自动静默启动（仅登录时后台运行，不弹出主界面）")
                self.chk_autostart.setEnabled(True)
            self._check_runtime_toggles_ready()

        def _err(_msg: str):
            self._auto_loaded = True
            if gen == self._auto_load_gen and not self._user_edited_autostart:
                self.chk_autostart.setText("开机自动静默启动（状态未知，可手动切换）")
                self.chk_autostart.setEnabled(True)
            self._check_runtime_toggles_ready()

        run_in_worker(_work, _done, _err, parent=self)

    def _on_recording_toggled(self, checked: bool) -> None:
        self._user_edited_recording = True
        self._rec_op_gen += 1
        gen = self._rec_op_gen
        self.chk_recording.setEnabled(False)
        self.lbl_rec_msg.setText("正在启动后台记录..." if checked else "正在停止后台记录...")

        def _work():
            if checked:
                ok = bool(start_collector_process())
                actual = True if ok else is_collector_running()
                return (ok, actual)
            ok = bool(stop_collector_process())
            actual = False if ok else is_collector_running()
            return (ok, actual)

        def _done(res):
            if gen != self._rec_op_gen:
                return
            ok, actual = res
            self.chk_recording.setEnabled(True)
            with QtCore.QSignalBlocker(self.chk_recording):
                self.chk_recording.setChecked(bool(actual))
            if ok and actual == checked:
                self.chk_recording.setText(
                    "后台记录：已开启（取消勾选将停止后台采集）" if actual else "后台记录：已停止（当前未进行后台采集）"
                )
                self.lbl_rec_msg.setText("后台记录已开启" if actual else "后台记录已停止")
            elif not checked and actual:
                self.chk_recording.setText("后台记录：停止失败（采集进程仍在运行）")
                self.lbl_rec_msg.setText("停止后台记录失败：采集进程仍在运行，请重试")
            else:
                self.chk_recording.setText("后台记录：未运行（启动未能确认）")
                self.lbl_rec_msg.setText("启动后台记录未能确认运行，请检查日志或重试")
            # Emit lightweight recordingToggled & statusChanged — NEVER full dataChanged rebuild!
            self.recordingToggled.emit(bool(actual))
            self.statusChanged.emit()

        def _err(err_txt: str):
            if gen != self._rec_op_gen:
                return
            self.chk_recording.setEnabled(True)
            with QtCore.QSignalBlocker(self.chk_recording):
                self.chk_recording.setChecked(not checked)
            self.lbl_rec_msg.setText(f"切换失败: {err_txt.splitlines()[0]}")

        run_in_worker(_work, _done, _err, parent=self)

    def _on_autostart_toggled(self, checked: bool) -> None:
        self._user_edited_autostart = True
        self._auto_op_gen += 1
        gen = self._auto_op_gen
        self.chk_autostart.setEnabled(False)
        self.lbl_rec_msg.setText("正在更新开机启动项...")

        def _work():
            return set_autostart_enabled(bool(checked))

        def _done(res):
            if gen != self._auto_op_gen:
                return
            ok, msg = res
            self.chk_autostart.setEnabled(True)
            if not ok:
                with QtCore.QSignalBlocker(self.chk_autostart):
                    self.chk_autostart.setChecked(not checked)
            else:
                self.chk_autostart.setText("开机自动静默启动（仅登录时后台运行，不弹出主界面）")
            self.lbl_rec_msg.setText(msg)

        def _err(err_txt: str):
            if gen != self._auto_op_gen:
                return
            self.chk_autostart.setEnabled(True)
            with QtCore.QSignalBlocker(self.chk_autostart):
                self.chk_autostart.setChecked(not checked)
            self.lbl_rec_msg.setText(f"更新自启失败: {err_txt.splitlines()[0]}")

        run_in_worker(_work, _done, _err, parent=self)

    def _on_privacy_toggled(self, checked: bool) -> None:
        self.chk_skip_private_browser.setEnabled(False)
        self.lbl_rec_msg.setText("正在更新隐私避让规则...")

        def _work():
            db = AuditDB(get_data_paths()["db_path"])
            try:
                updated = db.set_privacy_settings({"skip_private_browser": bool(checked)})
            finally:
                db.close()
            pipe_call({"cmd": "privacy_reload"}, timeout=2.0)
            log_audit_event(
                "PRIVACY_SETTINGS_UPDATED",
                "info",
                f"已更新隐私避让规则：无痕/InPrivate 浏览器窗口{'自动跳过截屏' if updated['skip_private_browser'] else '照常截屏'}",
            )
            return updated

        def _done(updated: Dict[str, Any]):
            self.chk_skip_private_browser.setEnabled(True)
            with QtCore.QSignalBlocker(self.chk_skip_private_browser):
                self.chk_skip_private_browser.setChecked(bool(updated["skip_private_browser"]))
            self.lbl_rec_msg.setText(
                "已开启无痕/InPrivate 浏览器窗口自动跳过截屏"
                if updated["skip_private_browser"]
                else "已关闭无痕浏览器跳过（密码管理器与网银窗口仍强制跳过）"
            )
            self.statusChanged.emit()

        def _err(err_txt: str):
            self.chk_skip_private_browser.setEnabled(True)
            with QtCore.QSignalBlocker(self.chk_skip_private_browser):
                self.chk_skip_private_browser.setChecked(not checked)
            self.lbl_rec_msg.setText(f"隐私规则更新失败: {err_txt.splitlines()[0]}")

        run_in_worker(_work, _done, _err, parent=self)

    def _on_save_retention_settings(self) -> None:
        days = int(self.spin_ret_days.value())
        max_gb = round(float(self.spin_ret_gb.value()), 1)
        self.btn_save_retention.setEnabled(False)
        self.lbl_ret_msg.setText("正在保存轮替规则...")

        def _work():
            db = AuditDB(get_data_paths()["db_path"])
            try:
                updated = db.set_retention_settings({"retention_days": days, "max_total_gb": max_gb})
            finally:
                db.close()
            pipe_call({"cmd": "retention_reload"}, timeout=2.0)
            log_audit_event(
                "RETENTION_SETTINGS_UPDATED",
                "info",
                f"已更新存储轮替规则：保留 {updated['retention_days']} 天，容量上限 {updated['max_total_gb']:g} GiB",
            )
            return updated

        def _done(updated: Dict[str, Any]):
            self.btn_save_retention.setEnabled(True)
            self._cur_retention_days = int(updated["retention_days"])
            self._cur_max_total_gb = float(updated["max_total_gb"])
            self.spin_ret_days.setValue(self._cur_retention_days)
            self.spin_ret_gb.setValue(self._cur_max_total_gb)
            self.btn_prune_now.setText(self._prune_button_label())
            self.lbl_ret_msg.setObjectName("SuccessLabel")
            self.lbl_ret_msg.style().unpolish(self.lbl_ret_msg)
            self.lbl_ret_msg.style().polish(self.lbl_ret_msg)
            self.lbl_ret_msg.setText(
                f"轮替规则已生效：保留 {self._cur_retention_days} 天 · 上限 {self._cur_max_total_gb:g} GiB"
            )
            self._sync_chip_highlights()
            self.statusChanged.emit()

        def _err(err_txt: str):
            self.btn_save_retention.setEnabled(True)
            self.lbl_ret_msg.setObjectName("ErrorLabel")
            self.lbl_ret_msg.style().unpolish(self.lbl_ret_msg)
            self.lbl_ret_msg.style().polish(self.lbl_ret_msg)
            self.lbl_ret_msg.setText(f"保存失败: {err_txt.splitlines()[0]}")

        run_in_worker(_work, _done, _err, parent=self)

    def _on_save_camera_settings(self) -> None:
        payload = {
            "enabled": self.chk_cam_enabled.isChecked(),
            "idle_threshold_min": float(self.spin_idle_min.value()),
            "cooldown_sec": int(self.spin_cd_sec.value()),
            "lock_min_sec": int(self.spin_lock_sec.value()),
            "on_idle_resume": self.chk_on_idle.isChecked(),
            "on_unlock_wake": self.chk_on_unlock.isChecked(),
            "on_usb": self.chk_on_usb.isChecked(),
            "on_pin_fuse": self.chk_on_fuse.isChecked(),
        }
        self.btn_save_cam.setEnabled(False)
        self.lbl_cam_msg.setText("正在保存...")

        def _work():
            db = AuditDB(get_data_paths()["db_path"])
            try:
                updated = db.set_camera_settings(payload)
            finally:
                db.close()
            pipe_call({"cmd": "camera_reload"}, timeout=2.0)
            log_audit_event(
                "CAMERA_SETTINGS_UPDATED",
                "info",
                f"已更新摄像头抓拍规则：{'启用' if updated['enabled'] else '停用'}，"
                f"静置 {updated['idle_threshold_min']} 分钟触发，冷却 {updated['cooldown_sec']} 秒，锁屏满 {updated['lock_min_sec']} 秒",
            )
            return updated

        def _done(updated: Dict[str, Any]):
            self.btn_save_cam.setEnabled(True)
            self.lbl_cam_msg.setObjectName("SuccessLabel")
            self.lbl_cam_msg.style().unpolish(self.lbl_cam_msg)
            self.lbl_cam_msg.style().polish(self.lbl_cam_msg)
            self.lbl_cam_msg.setText(
                f"配置已生效：静置 {updated['idle_threshold_min']} 分钟触发 · 冷却 {updated['cooldown_sec']} 秒"
            )
            self.statusChanged.emit()

        def _err(err_txt: str):
            self.btn_save_cam.setEnabled(True)
            self.lbl_cam_msg.setObjectName("ErrorLabel")
            self.lbl_cam_msg.style().unpolish(self.lbl_cam_msg)
            self.lbl_cam_msg.style().polish(self.lbl_cam_msg)
            self.lbl_cam_msg.setText(f"保存失败: {err_txt.splitlines()[0]}")

        run_in_worker(_work, _done, _err, parent=self)

    def _on_test_camera(self) -> None:
        self.btn_test_cam.setEnabled(False)
        self.btn_test_cam.setText("抓拍中...")

        def _work():
            resp = pipe_call({"cmd": "camera_test"}, timeout=10.0)
            if isinstance(resp, dict) and "ok" in resp:
                return resp
            from camera_audit import CameraAuditManager
            db = AuditDB(get_data_paths()["db_path"])
            try:
                ok, msg, info = CameraAuditManager(db).capture_sync("manual_test", "手动测试抓拍", manual=True)
                return {"ok": ok, "message": msg, "photo": info}
            finally:
                db.close()

        def _done(res: Dict[str, Any]):
            self.btn_test_cam.setEnabled(True)
            self.btn_test_cam.setText("立即抓拍测试")
            if res.get("ok"):
                self.lbl_cam_msg.setObjectName("SuccessLabel")
                self.lbl_cam_msg.style().unpolish(self.lbl_cam_msg)
                self.lbl_cam_msg.style().polish(self.lbl_cam_msg)
                self.lbl_cam_msg.setText(str(res.get("message") or "抓拍测试成功并已加密存储"))
                self.dataChanged.emit()
            else:
                self.lbl_cam_msg.setObjectName("ErrorLabel")
                self.lbl_cam_msg.style().unpolish(self.lbl_cam_msg)
                self.lbl_cam_msg.style().polish(self.lbl_cam_msg)
                self.lbl_cam_msg.setText(str(res.get("message") or res.get("error") or "抓拍测试失败"))

        def _err(err_txt: str):
            self.btn_test_cam.setEnabled(True)
            self.btn_test_cam.setText("立即抓拍测试")
            self.lbl_cam_msg.setObjectName("ErrorLabel")
            self.lbl_cam_msg.style().unpolish(self.lbl_cam_msg)
            self.lbl_cam_msg.style().polish(self.lbl_cam_msg)
            self.lbl_cam_msg.setText(f"抓拍测试失败: {err_txt.splitlines()[0]}")

        run_in_worker(_work, _done, _err, parent=self)

    def _on_prune_now(self) -> None:
        self.btn_prune_now.setEnabled(False)
        self.btn_prune_now.setText("正在整理存储空间...")

        def _work():
            resp = pipe_call({"cmd": "prune_now"}, timeout=20.0)
            if isinstance(resp, dict) and resp.get("ok") and "result" in resp:
                return resp["result"]
            db = AuditDB(get_data_paths()["db_path"])
            try:
                return enforce_retention(db)
            finally:
                db.close()

        def _done(res: Dict[str, Any]):
            self.btn_prune_now.setEnabled(True)
            self.btn_prune_now.setText(self._prune_button_label())
            max_gb = res.get("max_gb", self._cur_max_total_gb)
            total_gb = res.get("total_gb", 0)
            extra = ""
            if res.get("quota_paused"):
                msg = str(res.get("quota_status_msg") or "已触发写入保护")
                self.lbl_quota_warn.setText(f"存储保护已触发：{msg}")
                self.lbl_quota_warn.show()
                extra = f"\n注意：{msg}"
            else:
                self.lbl_quota_warn.hide()
            QtWidgets.QMessageBox.information(
                self,
                "整理完成",
                f"空间整理完成：当前占用 {total_gb} GiB / {max_gb:g} GiB{extra}",
            )
            self.dataChanged.emit()

        def _err(err_txt: str):
            self.btn_prune_now.setEnabled(True)
            self.btn_prune_now.setText(self._prune_button_label())
            QtWidgets.QMessageBox.warning(self, "整理失败", err_txt.splitlines()[0])

        run_in_worker(_work, _done, _err, parent=self)

    def _on_save_keys(self) -> None:
        old_master = self.edt_km_old.text().strip()
        new_pin = self.edt_km_pin.text().strip()
        new_master = self.edt_km_new.text().strip()
        self.lbl_km_err.setText("")
        if not old_master:
            self.lbl_km_err.setText("请输入当前恢复主密钥")
            return
        if not new_pin and not new_master:
            self.lbl_km_err.setText("请填写新 4 位快捷 PIN 或新恢复主密钥")
            return

        self.btn_save_keys.setEnabled(False)

        def _work():
            auth = TwoTierVaultAuth(get_data_paths()["data_dir"])
            if new_master:
                ok, msg, priv_raw = auth.change_master_key(old_master, new_master, new_pin=new_pin or None)
                if ok and priv_raw is not None:
                    log_audit_event("VAULT_MASTER_CHANGED", "warn", "已轮换恢复主密钥（历史加密记录无缝兼容）")
                return (ok, msg, priv_raw)
            ok, msg, priv_raw = auth.change_pin(old_master, new_pin)
            if ok and priv_raw is not None:
                log_audit_event("VAULT_PIN_CHANGED", "warn", "已更新 4 位快捷密码")
            return (ok, msg, priv_raw)

        def _done(res):
            self.btn_save_keys.setEnabled(True)
            ok, msg, priv_raw = res
            if not ok or priv_raw is None:
                self.lbl_km_err.setText(msg or "更新失败")
                return
            self.edt_km_old.clear()
            self.edt_km_pin.clear()
            self.edt_km_new.clear()
            self.privKeyUpdated.emit(priv_raw)
            QtWidgets.QMessageBox.information(self, "更新成功", "密钥配置已更新。")
            self.statusChanged.emit()

        def _err(err_txt: str):
            self.btn_save_keys.setEnabled(True)
            self.lbl_km_err.setText(f"更新失败: {err_txt.splitlines()[0]}")

        run_in_worker(_work, _done, _err, parent=self)

    def _on_deep_lock(self) -> None:
        reply = QtWidgets.QMessageBox.question(
            self,
            "确认启用深度锁定",
            "确认启用深度锁定？\n此操作将立即清除 4 位快捷密码缓存，下次须使用恢复主密钥解锁。",
            QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
        )
        if reply != QtWidgets.QMessageBox.StandardButton.Yes:
            return
        self.btn_deep_lock.setEnabled(False)
        self.btn_deep_lock.setText("正在锁定...")

        def _work():
            auth = TwoTierVaultAuth(get_data_paths()["data_dir"])
            auth.deep_lock()
            return True

        def _done(_ok: bool):
            # Immediately mask & switch to Master-Key AuthGate, then write audit log asynchronously
            run_in_worker(
                lambda: log_audit_event(
                    "VAULT_DEEP_LOCK",
                    "info",
                    "已启用深度锁定（已清除快捷密码缓存，下次须使用恢复主密钥解锁）",
                ),
            )
            self.deepLocked.emit()
            self.accept()

        def _err(err_txt: str):
            self.btn_deep_lock.setEnabled(True)
            self.btn_deep_lock.setText("启用深度锁定")
            QtWidgets.QMessageBox.warning(self, "锁定失败", err_txt.splitlines()[0])

        run_in_worker(_work, _done, _err, parent=self)

    def _on_purge_all(self) -> None:
        master_key = self.edt_purge_master.text().strip()
        self.lbl_purge_err.setText("")
        if not master_key:
            self.lbl_purge_err.setText("请输入恢复主密钥以授权清空")
            return
        reply = QtWidgets.QMessageBox.warning(
            self,
            "确认清空数据",
            "此操作将永久清除全部加密截屏、事件记录与镜像日志且不可恢复，是否继续？",
            QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
        )
        if reply != QtWidgets.QMessageBox.StandardButton.Yes:
            return
        self.execute_purge_all(master_key)

    def execute_purge_all(self, master_key: str) -> None:
        self.btn_purge_all.setEnabled(False)
        self.btn_purge_all.setText("正在验证并清理数据...")

        def _verify_work():
            paths = get_data_paths()
            auth = TwoTierVaultAuth(paths["data_dir"])
            ok, msg, priv_raw, wait = auth.login_with_master(master_key, new_pin=None)
            if not ok or priv_raw is None:
                sev = "alert" if wait > 0 else "warn"
                log_audit_event("WEB_PURGE_FAIL", sev, f"尝试清空审计数据时恢复主密钥验证失败：{msg}")
                pipe_call({"cmd": "trigger_frame", "reason": "unlock"}, timeout=2.0)
                return (False, msg)
            return (True, "ok")

        def _after_verify(vres):
            ok, msg = vres
            if not ok:
                self.btn_purge_all.setEnabled(True)
                self.btn_purge_all.setText("清空全部审计数据")
                self.lbl_purge_err.setText(f"恢复主密钥验证失败：{msg}")
                return

            if self._prepare_db_close_cb is not None:
                self._prepare_db_close_cb()
            close_all_gui_db_connections()

            def _purge_work():
                resp = pipe_call({"cmd": "purge_all"}, timeout=30.0)
                if isinstance(resp, dict) and resp.get("ok"):
                    return resp.get("result") or resp

                # Offline fallback with verified file deletion counts (R02)
                paths = get_data_paths()
                before_bytes = compute_dir_size_bytes(paths["data_dir"])
                removed_frames = 0
                removed_cam = 0
                failed_files: List[str] = []

                for tdir, is_cam in ((paths["frames_dir"], False), (paths["camera_dir"], True)):
                    if not tdir.exists():
                        continue
                    for root, dirs, files in os.walk(tdir, topdown=False):
                        for fn in files:
                            fp = Path(root) / fn
                            try:
                                fp.unlink()
                                if not fp.exists():
                                    if is_cam:
                                        removed_cam += 1
                                    else:
                                        removed_frames += 1
                                else:
                                    failed_files.append(str(fp))
                            except OSError:
                                if fp.exists():
                                    failed_files.append(str(fp))
                        for dn in dirs:
                            dp = Path(root) / dn
                            try:
                                dp.rmdir()
                            except OSError:
                                pass

                db = AuditDB(paths["db_path"])
                try:
                    dbc = db.purge_all_tables()
                    after_bytes = compute_dir_size_bytes(paths["data_dir"])
                    db.set_meta("total_bytes", str(after_bytes))
                    db.set_meta("quota_paused", "0")
                    db.set_meta("quota_status_msg", "")
                finally:
                    db.close()

                vacuum_ok = bool(dbc.get("vacuum_ok", True))
                mirror_cleared = bool(dbc.get("mirror_cleared", True))
                return {
                    "ok": (len(failed_files) == 0 and vacuum_ok and mirror_cleared),
                    "removed_frame_files": removed_frames,
                    "removed_camera_files": removed_cam,
                    "failed_file_count": len(failed_files),
                    "failed_files": failed_files[:20],
                    "vacuum_ok": vacuum_ok,
                    "mirror_cleared": mirror_cleared,
                    "db_deleted": dbc,
                    "freed_mb": round(max(0, before_bytes - after_bytes) / (1024 * 1024), 2),
                    "remaining_mb": round(after_bytes / (1024 * 1024), 2),
                }

            def _purge_done(res: Dict[str, Any]):
                self.btn_purge_all.setEnabled(True)
                self.btn_purge_all.setText("清空全部审计数据")
                self.edt_purge_master.clear()
                self.purgedAll.emit()
                failed_cnt = int(res.get("failed_file_count", 0))
                vacuum_ok = bool(res.get("vacuum_ok", True))
                mirror_ok = bool(res.get("mirror_cleared", True))
                base_msg = (
                    f"实际清理屏幕截图 {res.get('removed_frame_files', 0)} 帧、"
                    f"抓拍图像 {res.get('removed_camera_files', 0)} 项，释放空间 {res.get('freed_mb', 0)} MB。"
                )
                if failed_cnt > 0 or not vacuum_ok or not mirror_ok:
                    notes = []
                    if failed_cnt > 0:
                        notes.append(f"有 {failed_cnt} 个文件被占用未能删除")
                    if not vacuum_ok:
                        notes.append("数据库 VACUUM 物理压缩未完成")
                    if not mirror_ok:
                        notes.append("镜像日志未能清空")
                    QtWidgets.QMessageBox.warning(
                        self,
                        "清理部分完成",
                        f"{base_msg}\n未完全清理项：{'；'.join(notes)}。请关闭占用程序后重试。",
                    )
                else:
                    QtWidgets.QMessageBox.information(self, "清理完成", f"已清空全部审计数据：{base_msg}")
                self.accept()

            def _purge_err(err_txt: str):
                self.btn_purge_all.setEnabled(True)
                self.btn_purge_all.setText("清空全部审计数据")
                self.lbl_purge_err.setText(f"清理失败: {err_txt.splitlines()[0]}")

            run_in_worker(_purge_work, _purge_done, _purge_err, parent=self)

        run_in_worker(_verify_work, _after_verify, parent=self)
