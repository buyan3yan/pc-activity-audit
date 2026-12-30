"""View 1: Timeline Replay (model-based event list, keyset pagination, coalesced scrub, R09 fixed)."""
from __future__ import annotations

from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

from PySide6 import QtCore, QtGui, QtWidgets

from gui import close_tracked_readonly_db, format_time, get_data_paths, open_tracked_readonly_db, run_in_worker
from gui.event_model import EventFeedDelegate, EventFeedModel, ROLE_ROW_DICT
from gui.theme import get_theme_colors
from gui.timeline_widget import TimelineScrubberWidget
from vault_crypto import decrypt_frame_bytes

_EVENT_PAGE_SIZE = 80
_FRAME_CACHE_MAX_BYTES = 96 * 1024 * 1024  # 96 MiB RAM budget (prevents unbounded QPixmap bloat)
_FRAME_CACHE_MAX_ITEMS = 24
_NEAREST_WARN_DELTA_SEC = 15.0


class _ViewportWidget(QtWidgets.QFrame):
    clicked = QtCore.Signal()

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self.setObjectName("ViewportBox")
        self.setMinimumHeight(260)
        self.setSizePolicy(QtWidgets.QSizePolicy.Policy.Expanding, QtWidgets.QSizePolicy.Policy.Expanding)
        self.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)

        self._pixmap: Optional[QtGui.QPixmap] = None
        self._pixmap_key: str = ""
        self._scaled_cache: Optional[QtGui.QPixmap] = None
        self._scaled_cache_sig: Optional[Tuple[str, int, int]] = None
        self._empty_text = "当日暂无截屏记录（锁屏或静置期间自动休眠）"

        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)

        top_bar = QtWidgets.QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        self.pill_left = QtWidgets.QFrame()
        self.pill_left.setStyleSheet(
            "background-color: rgba(28, 28, 30, 196); border: 1px solid rgba(255,255,255,36); border-radius: 14px;"
        )
        pl = QtWidgets.QHBoxLayout(self.pill_left)
        pl.setContentsMargins(11, 4, 11, 4)
        pl.setSpacing(7)
        self.dot_lbl = QtWidgets.QLabel()
        self.dot_lbl.setFixedSize(8, 8)
        self.dot_lbl.setStyleSheet("background-color: #0A84FF; border-radius: 4px; border: none;")
        self.lbl_time = QtWidgets.QLabel("--:--:--")
        self.lbl_time.setStyleSheet(
            "color: #F5F5F7; font-family: 'Cascadia Mono', 'Consolas', monospace; font-size: 12px; border: none; background: transparent;"
        )
        self.lbl_sep = QtWidgets.QLabel("·")
        self.lbl_sep.setStyleSheet("color: rgba(245,245,247,120); border: none; background: transparent;")
        self.lbl_exe = QtWidgets.QLabel("--")
        self.lbl_exe.setStyleSheet("color: #F5F5F7; font-size: 12px; border: none; background: transparent;")
        pl.addWidget(self.dot_lbl)
        pl.addWidget(self.lbl_time)
        pl.addWidget(self.lbl_sep)
        pl.addWidget(self.lbl_exe)

        self.pill_right = QtWidgets.QLabel("--")
        self.pill_right.setStyleSheet(
            "background-color: rgba(28, 28, 30, 196); border: 1px solid rgba(255,255,255,36);"
            "border-radius: 14px; padding: 4px 11px; color: rgba(245,245,247,225);"
            "font-family: 'Cascadia Mono', 'Consolas', monospace; font-size: 11px;"
        )
        top_bar.addWidget(self.pill_left, 0, QtCore.Qt.AlignmentFlag.AlignLeft)
        top_bar.addStretch(1)
        top_bar.addWidget(self.pill_right, 0, QtCore.Qt.AlignmentFlag.AlignRight)
        layout.addLayout(top_bar)
        layout.addStretch(1)

        self.pill_left.hide()
        self.pill_right.hide()

    def set_frame_meta(self, time_str: str, exe_name: str, trigger: str, is_alert: bool) -> None:
        self.lbl_time.setText(time_str)
        self.lbl_exe.setText(exe_name or "桌面")
        self.pill_right.setText(trigger or "change")
        dot_col = "#FF453A" if is_alert else "#0A84FF"
        self.dot_lbl.setStyleSheet(f"background-color: {dot_col}; border-radius: 4px; border: none;")
        self.pill_left.show()
        self.pill_right.show()

    def set_pixmap(self, pm: Optional[QtGui.QPixmap], empty_msg: str = "", cache_key: str = "") -> None:
        self._pixmap = pm
        self._pixmap_key = cache_key or str(id(pm))
        self._scaled_cache = None
        self._scaled_cache_sig = None
        if empty_msg:
            self._empty_text = empty_msg
        if pm is None or pm.isNull():
            self.pill_left.hide()
            self.pill_right.hide()
        self.update()

    def current_pixmap(self) -> Optional[QtGui.QPixmap]:
        return self._pixmap

    def mousePressEvent(self, event: QtGui.QMouseEvent) -> None:
        if event.button() == QtCore.Qt.MouseButton.LeftButton and self._pixmap and not self._pixmap.isNull():
            self.clicked.emit()
        super().mousePressEvent(event)

    def paintEvent(self, event: QtGui.QPaintEvent) -> None:
        super().paintEvent(event)
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.RenderHint.SmoothPixmapTransform, True)
        rect = self.rect().adjusted(4, 4, -4, -4)
        if self._pixmap is not None and not self._pixmap.isNull() and rect.width() > 4 and rect.height() > 4:
            sig = (self._pixmap_key, rect.width(), rect.height())
            if self._scaled_cache is None or self._scaled_cache_sig != sig:
                self._scaled_cache = self._pixmap.scaled(
                    rect.size(),
                    QtCore.Qt.AspectRatioMode.KeepAspectRatio,
                    QtCore.Qt.TransformationMode.SmoothTransformation,
                )
                self._scaled_cache_sig = sig
            scaled = self._scaled_cache
            x = rect.x() + (rect.width() - scaled.width()) // 2
            y = rect.y() + (rect.height() - scaled.height()) // 2
            painter.drawPixmap(x, y, scaled)
        else:
            painter.setPen(QtGui.QColor("#A1A1A6"))
            painter.drawText(rect, QtCore.Qt.AlignmentFlag.AlignCenter | QtCore.Qt.TextFlag.TextWordWrap, self._empty_text)


class ReplayView(QtWidgets.QWidget):
    zoomRequested = QtCore.Signal(QtGui.QPixmap)

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self._day: str = ""
        self._frames: List[Dict[str, Any]] = []
        self._events: List[Dict[str, Any]] = []
        self._timeline_markers: List[Dict[str, Any]] = []
        self._alert_frame_idxs: List[int] = []
        self._idx: int = 0
        self._cat: str = "all"
        self._speed_ms: int = 450
        self._priv_raw: Optional[bytes] = None
        self._colors: Dict[str, str] = get_theme_colors("light")

        # R09 + coalesced scrubbing state (1 active decode + at most 1 pending latest decode)
        self._render_gen: int = 0
        self._decode_in_flight: bool = False
        self._pending_decode: Optional[Tuple[int, str, Optional[float]]] = None
        self._pixmap_cache: OrderedDict[str, Tuple[QtGui.QPixmap, int]] = OrderedDict()
        self._pixmap_cache_bytes: int = 0

        # DB keyset pagination state
        self._db_backed: bool = False
        self._feed_gen: int = 0
        self._feed_total: int = 0
        self._feed_has_more: bool = False
        self._feed_loading_more: bool = False
        self._feed_cursor: Optional[Tuple[float, int]] = None
        self._feed_max_id: Optional[int] = None
        self._last_jump_event_ts: Optional[float] = None

        self._play_timer = QtCore.QTimer(self)
        self._play_timer.timeout.connect(self._on_play_tick)

        self._build_ui()

    def _build_ui(self) -> None:
        root = QtWidgets.QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Left cinema area
        cinema = QtWidgets.QWidget()
        cl = QtWidgets.QVBoxLayout(cinema)
        cl.setContentsMargins(20, 18, 20, 18)
        cl.setSpacing(14)

        self.viewport = _ViewportWidget()
        self.viewport.clicked.connect(self._on_viewport_clicked)
        cl.addWidget(self.viewport, 1)

        scrub_card = QtWidgets.QFrame()
        scrub_card.setObjectName("ScrubberCard")
        sl = QtWidgets.QVBoxLayout(scrub_card)
        sl.setContentsMargins(14, 12, 14, 12)
        sl.setSpacing(10)

        self.timeline = TimelineScrubberWidget()
        self.timeline.indexSelected.connect(self._on_scrub_index)
        self.timeline.scrubFinished.connect(self._on_scrub_finished)
        sl.addWidget(self.timeline)

        ctrl_row = QtWidgets.QHBoxLayout()
        ctrl_row.setSpacing(6)

        self.btn_prev_alert = QtWidgets.QPushButton("⏮")
        self.btn_prev_alert.setObjectName("PillButton")
        self.btn_prev_alert.setToolTip("上一异常节点")
        self.btn_prev_alert.setFixedWidth(36)

        self.btn_step_back = QtWidgets.QPushButton("◀")
        self.btn_step_back.setObjectName("PillButton")
        self.btn_step_back.setToolTip("上一帧 (←)")
        self.btn_step_back.setFixedWidth(36)

        self.btn_play = QtWidgets.QPushButton("▶ 播放")
        self.btn_play.setObjectName("PrimaryButton")
        self.btn_play.setMinimumWidth(82)

        self.btn_step_fwd = QtWidgets.QPushButton("▶")
        self.btn_step_fwd.setObjectName("PillButton")
        self.btn_step_fwd.setToolTip("下一帧 (→)")
        self.btn_step_fwd.setFixedWidth(36)

        self.btn_next_alert = QtWidgets.QPushButton("⏭")
        self.btn_next_alert.setObjectName("PillButton")
        self.btn_next_alert.setToolTip("下一异常节点")
        self.btn_next_alert.setFixedWidth(36)

        ctrl_row.addWidget(self.btn_prev_alert)
        ctrl_row.addWidget(self.btn_step_back)
        ctrl_row.addWidget(self.btn_play)
        ctrl_row.addWidget(self.btn_step_fwd)
        ctrl_row.addWidget(self.btn_next_alert)

        speed_box = QtWidgets.QFrame()
        speed_box.setObjectName("SegBox")
        sbl = QtWidgets.QHBoxLayout(speed_box)
        sbl.setContentsMargins(2, 2, 2, 2)
        sbl.setSpacing(2)
        self._speed_btns: Dict[int, QtWidgets.QPushButton] = {}
        for ms, lbl in ((900, "1×"), (450, "2×"), (180, "5×"), (90, "10×")):
            b = QtWidgets.QPushButton(lbl)
            b.setObjectName("SegButton")
            b.setProperty("active", "true" if ms == self._speed_ms else "false")
            b.clicked.connect(lambda _=False, m=ms: self._set_speed(m))
            self._speed_btns[ms] = b
            sbl.addWidget(b)
        ctrl_row.addWidget(speed_box)

        self.lbl_counter = QtWidgets.QLabel("0 / 0")
        self.lbl_counter.setObjectName("MonoLabel")
        ctrl_row.addWidget(self.lbl_counter)
        ctrl_row.addSpacing(8)

        self.lbl_caption = QtWidgets.QLabel("--")
        self.lbl_caption.setObjectName("MutedLabel")
        self.lbl_caption.setAlignment(QtCore.Qt.AlignmentFlag.AlignRight | QtCore.Qt.AlignmentFlag.AlignVCenter)
        ctrl_row.addWidget(self.lbl_caption, 1)

        sl.addLayout(ctrl_row)
        cl.addWidget(scrub_card)
        root.addWidget(cinema, 1)

        # Right Event Inspector (332px) using high-performance QListView + Model + Delegate
        inspector = QtWidgets.QFrame()
        inspector.setObjectName("Inspector")
        inspector.setFixedWidth(332)
        il = QtWidgets.QVBoxLayout(inspector)
        il.setContentsMargins(0, 0, 0, 0)
        il.setSpacing(0)

        insp_head = QtWidgets.QWidget()
        ihl = QtWidgets.QVBoxLayout(insp_head)
        ihl.setContentsMargins(16, 14, 16, 12)
        ihl.setSpacing(10)

        top_lbl_row = QtWidgets.QHBoxLayout()
        t_lbl = QtWidgets.QLabel("当日事件记录")
        t_lbl.setObjectName("CardTitle")
        self.lbl_ev_count = QtWidgets.QLabel("0 项")
        self.lbl_ev_count.setObjectName("MonoLabel")
        top_lbl_row.addWidget(t_lbl)
        top_lbl_row.addStretch(1)
        top_lbl_row.addWidget(self.lbl_ev_count)
        ihl.addLayout(top_lbl_row)

        cat_box = QtWidgets.QFrame()
        cat_box.setObjectName("SegBox")
        cbl = QtWidgets.QHBoxLayout(cat_box)
        cbl.setContentsMargins(2, 2, 2, 2)
        cbl.setSpacing(2)
        self._cat_btns: Dict[str, QtWidgets.QPushButton] = {}
        for cat, lbl in (("all", "全部"), ("security", "安全"), ("file", "文件"), ("usb", "外设")):
            b = QtWidgets.QPushButton(lbl)
            b.setObjectName("SegButton")
            b.setProperty("active", "true" if cat == self._cat else "false")
            b.clicked.connect(lambda _=False, c=cat: self._set_category(c))
            self._cat_btns[cat] = b
            cbl.addWidget(b, 1)
        ihl.addWidget(cat_box)
        il.addWidget(insp_head)

        self.event_model = EventFeedModel(show_date=False, parent=self)
        self.event_delegate = EventFeedDelegate(show_date=False, parent=self)
        self.event_list = QtWidgets.QListView()
        self.event_list.setModel(self.event_model)
        self.event_list.setItemDelegate(self.event_delegate)
        self.event_list.setUniformItemSizes(True)
        self.event_list.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        self.event_list.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.event_list.setVerticalScrollMode(QtWidgets.QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.event_list.setMouseTracking(True)
        self.event_list.clicked.connect(self._on_event_index_clicked)
        self.event_list.verticalScrollBar().valueChanged.connect(self._on_feed_scroll)
        il.addWidget(self.event_list, 1)

        self.lbl_feed_empty = QtWidgets.QLabel("当前筛选条件下暂无记录")
        self.lbl_feed_empty.setObjectName("MutedLabel")
        self.lbl_feed_empty.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.lbl_feed_empty.setContentsMargins(16, 24, 16, 24)
        self.lbl_feed_empty.hide()
        il.addWidget(self.lbl_feed_empty)

        root.addWidget(inspector)

        self.btn_play.clicked.connect(self.toggle_play)
        self.btn_step_back.clicked.connect(lambda: (self.stop_play(), self.step_frame(-1)))
        self.btn_step_fwd.clicked.connect(lambda: (self.stop_play(), self.step_frame(1)))
        self.btn_prev_alert.clicked.connect(self.jump_prev_alert)
        self.btn_next_alert.clicked.connect(self.jump_next_alert)

    def set_theme_colors(self, colors: Dict[str, str]) -> None:
        self._colors = colors
        self.timeline.set_theme_colors(colors)
        self.event_delegate.set_theme_colors(colors)
        self.event_list.viewport().update()

    def set_priv_key(self, priv_raw: Optional[bytes]) -> None:
        self._priv_raw = priv_raw
        if priv_raw is None:
            self.clear_cache()

    def clear_cache(self) -> None:
        self.stop_play()
        self._render_gen += 1
        self._feed_gen += 1
        self._pending_decode = None
        self._pixmap_cache.clear()
        self._pixmap_cache_bytes = 0
        self.viewport.set_pixmap(None)

    def clear_data(self) -> None:
        """Completely clear displayed frames, metadata, and event feed on session lock (R11)."""
        self.clear_cache()
        self._day = ""
        self._frames = []
        self._events = []
        self._timeline_markers = []
        self._alert_frame_idxs = []
        self._idx = 0
        self._db_backed = False
        self._feed_total = 0
        self._feed_has_more = False
        self._feed_cursor = None
        self._feed_max_id = None
        self._last_jump_event_ts = None
        self.event_model.clear()
        self.timeline.set_data([], [], 0)
        self.lbl_counter.setText("0 / 0")
        self.lbl_caption.setText("--")
        self.lbl_ev_count.setText("0 项")
        self.viewport.set_pixmap(None, "保管库已锁定")

    def set_day_data(
        self,
        frames: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        target_ts: Optional[float] = None,
        *,
        day: str = "",
        timeline_markers: Optional[List[Dict[str, Any]]] = None,
        total_events: Optional[int] = None,
        db_backed: bool = False,
        max_event_id: Optional[int] = None,
    ) -> None:
        self.stop_play()
        self._feed_gen += 1
        self._day = day
        self._frames = frames or []
        self._events = events or []
        self._timeline_markers = timeline_markers if timeline_markers is not None else self._events
        self._db_backed = bool(db_backed and day)
        self._feed_max_id = max_event_id
        self._last_jump_event_ts = target_ts

        self._alert_frame_idxs = []
        if self._frames:
            seen: set[int] = set()
            for ev in self._timeline_markers:
                if ev.get("severity") in ("warn", "alert"):
                    fi = self.nearest_frame_idx(float(ev["ts"]))
                    if fi not in seen:
                        seen.add(fi)
                        self._alert_frame_idxs.append(fi)
            self._alert_frame_idxs.sort()
            self._idx = self.nearest_frame_idx(target_ts) if target_ts is not None else (len(self._frames) - 1)
        else:
            self._idx = 0

        self.timeline.set_data(self._frames, self._timeline_markers, self._idx)

        if self._db_backed:
            # First page already fetched for current category (or "all")
            self._feed_total = int(total_events) if total_events is not None else len(self._events)
            self._feed_has_more = len(self._events) < self._feed_total
            if self._events:
                last = self._events[-1]
                self._feed_cursor = (float(last["ts"]), int(last["id"]))
            else:
                self._feed_cursor = None
            self._feed_loading_more = False
            self._apply_model_rows(self._events, self._feed_total)
            if self._cat != "all":
                self._reload_db_category_feed()
        else:
            self._render_event_feed()

        self._render_current_frame(event_ts=target_ts)

    def _apply_model_rows(self, rows: List[Dict[str, Any]], total: int) -> None:
        self.lbl_ev_count.setText(f"{total} 项")
        self.event_model.set_rows(rows)
        if not rows:
            self.event_list.hide()
            self.lbl_feed_empty.show()
        else:
            self.lbl_feed_empty.hide()
            self.event_list.show()

    def _render_event_feed(self) -> None:
        if self._db_backed:
            self._reload_db_category_feed()
            return
        filtered = [e for e in self._events if self._cat == "all" or e.get("category") == self._cat]
        self._apply_model_rows(filtered, len(filtered))

    def _reload_db_category_feed(self) -> None:
        if not self._day:
            return
        self._feed_gen += 1
        gen = self._feed_gen
        day = self._day
        cat = self._cat
        max_id = self._feed_max_id
        self._feed_loading_more = True

        def _work():
            db_path = get_data_paths()["db_path"]
            if not db_path.is_file():
                return {"rows": [], "total": 0}
            conn = open_tracked_readonly_db(db_path)
            try:
                clauses = ["day = ?"]
                params: List[Any] = [day]
                if cat != "all":
                    clauses.append("category = ?")
                    params.append(cat)
                if max_id is not None:
                    clauses.append("id <= ?")
                    params.append(max_id)
                where = " AND ".join(clauses)
                total = int(conn.execute(f"SELECT COUNT(*) AS c FROM events WHERE {where}", tuple(params)).fetchone()["c"])
                rows = [
                    dict(r)
                    for r in conn.execute(
                        f"SELECT id, ts, day, category, event_type, severity, summary, detail "
                        f"FROM events WHERE {where} ORDER BY ts DESC, id DESC LIMIT ?",
                        tuple(params) + (_EVENT_PAGE_SIZE,),
                    ).fetchall()
                ]
                return {"rows": rows, "total": total}
            finally:
                close_tracked_readonly_db(conn)

        def _done(res: Dict[str, Any]):
            if gen != self._feed_gen:
                return
            self._feed_loading_more = False
            rows = res["rows"]
            total = int(res["total"])
            self._events = rows
            self._feed_total = total
            self._feed_has_more = len(rows) < total
            if rows:
                last = rows[-1]
                self._feed_cursor = (float(last["ts"]), int(last["id"]))
            else:
                self._feed_cursor = None
            self._apply_model_rows(rows, total)

        def _err(_msg: str):
            if gen == self._feed_gen:
                self._feed_loading_more = False

        run_in_worker(_work, _done, _err, parent=self)

    def _on_feed_scroll(self, value: int) -> None:
        if not self._db_backed or not self._feed_has_more or self._feed_loading_more:
            return
        sb = self.event_list.verticalScrollBar()
        if sb.maximum() > 0 and value >= sb.maximum() - 180:
            self._load_next_event_page()

    def _load_next_event_page(self) -> None:
        if not self._day or not self._feed_cursor or self._feed_loading_more:
            return
        gen = self._feed_gen
        day = self._day
        cat = self._cat
        cur_ts, cur_id = self._feed_cursor
        max_id = self._feed_max_id
        self._feed_loading_more = True

        def _work():
            db_path = get_data_paths()["db_path"]
            if not db_path.is_file():
                return []
            conn = open_tracked_readonly_db(db_path)
            try:
                clauses = ["day = ?", "(ts, id) < (?, ?)"]
                params: List[Any] = [day, cur_ts, cur_id]
                if cat != "all":
                    clauses.append("category = ?")
                    params.append(cat)
                if max_id is not None:
                    clauses.append("id <= ?")
                    params.append(max_id)
                where = " AND ".join(clauses)
                return [
                    dict(r)
                    for r in conn.execute(
                        f"SELECT id, ts, day, category, event_type, severity, summary, detail "
                        f"FROM events WHERE {where} ORDER BY ts DESC, id DESC LIMIT ?",
                        tuple(params) + (_EVENT_PAGE_SIZE,),
                    ).fetchall()
                ]
            finally:
                close_tracked_readonly_db(conn)

        def _done(more_rows: List[Dict[str, Any]]):
            if gen != self._feed_gen:
                return
            self._feed_loading_more = False
            if not more_rows:
                self._feed_has_more = False
                return
            self._events.extend(more_rows)
            self.event_model.append_rows(more_rows)
            last = more_rows[-1]
            self._feed_cursor = (float(last["ts"]), int(last["id"]))
            self._feed_has_more = len(self._events) < self._feed_total and len(more_rows) == _EVENT_PAGE_SIZE

        def _err(_msg: str):
            if gen == self._feed_gen:
                self._feed_loading_more = False

        run_in_worker(_work, _done, _err, parent=self)

    def jump_to_ts(self, ts: float) -> None:
        if not self._frames:
            return
        self.stop_play()
        self._last_jump_event_ts = float(ts)
        self._idx = self.nearest_frame_idx(ts)
        self._render_current_frame(event_ts=float(ts))

    def nearest_frame_idx(self, ts: float) -> int:
        n = len(self._frames)
        if n <= 1:
            return 0
        lo, hi = 0, n - 1
        while lo < hi:
            mid = (lo + hi) >> 1
            if float(self._frames[mid]["ts"]) < ts:
                lo = mid + 1
            else:
                hi = mid
        if lo > 0 and abs(float(self._frames[lo - 1]["ts"]) - ts) < abs(float(self._frames[lo]["ts"]) - ts):
            return lo - 1
        return lo

    def step_frame(self, delta: int) -> None:
        if not self._frames:
            return
        self._last_jump_event_ts = None
        self._idx = max(0, min(len(self._frames) - 1, self._idx + delta))
        self._render_current_frame()

    def jump_prev_alert(self) -> None:
        self.stop_play()
        self._last_jump_event_ts = None
        prev = [i for i in self._alert_frame_idxs if i < self._idx]
        if prev:
            self._idx = prev[-1]
            self._render_current_frame()

    def jump_next_alert(self) -> None:
        self.stop_play()
        self._last_jump_event_ts = None
        nxt = [i for i in self._alert_frame_idxs if i > self._idx]
        if nxt:
            self._idx = nxt[0]
            self._render_current_frame()

    def toggle_play(self) -> None:
        if self._play_timer.isActive():
            self.stop_play()
            return
        if not self._frames:
            return
        if self._idx >= len(self._frames) - 1:
            self._idx = 0
        self._last_jump_event_ts = None
        self.btn_play.setText("⏸ 暂停")
        self._play_timer.start(self._speed_ms)

    def stop_play(self) -> None:
        if self._play_timer.isActive():
            self._play_timer.stop()
        self.btn_play.setText("▶ 播放")

    def _on_play_tick(self) -> None:
        if self._idx < len(self._frames) - 1:
            self._idx += 1
            self._render_current_frame()
        else:
            self.stop_play()

    def _set_speed(self, ms: int) -> None:
        self._speed_ms = ms
        for m, b in self._speed_btns.items():
            b.setProperty("active", "true" if m == ms else "false")
            b.style().unpolish(b)
            b.style().polish(b)
        if self._play_timer.isActive():
            self._play_timer.start(self._speed_ms)

    def _set_category(self, cat: str) -> None:
        self._cat = cat
        for c, b in self._cat_btns.items():
            b.setProperty("active", "true" if c == cat else "false")
            b.style().unpolish(b)
            b.style().polish(b)
        self._render_event_feed()

    def _on_scrub_index(self, idx: int) -> None:
        self.stop_play()
        self._last_jump_event_ts = None
        self._idx = idx
        self._render_current_frame()

    def _on_scrub_finished(self, idx: int) -> None:
        self._idx = idx
        self._render_current_frame()

    def _on_viewport_clicked(self) -> None:
        pm = self.viewport.current_pixmap()
        if pm is not None and not pm.isNull():
            self.zoomRequested.emit(pm)

    def _on_event_index_clicked(self, index: QtCore.QModelIndex) -> None:
        ev = index.data(ROLE_ROW_DICT)
        if isinstance(ev, dict) and ev.get("ts") is not None:
            self.jump_to_ts(float(ev["ts"]))

    def _put_pixmap_cache(self, rel: str, pm: QtGui.QPixmap) -> None:
        est_bytes = max(1, pm.width() * pm.height() * 4)
        old = self._pixmap_cache.pop(rel, None)
        if old is not None:
            self._pixmap_cache_bytes = max(0, self._pixmap_cache_bytes - old[1])
        self._pixmap_cache[rel] = (pm, est_bytes)
        self._pixmap_cache_bytes += est_bytes
        while len(self._pixmap_cache) > _FRAME_CACHE_MAX_ITEMS or (
            self._pixmap_cache_bytes > _FRAME_CACHE_MAX_BYTES and len(self._pixmap_cache) > 2
        ):
            _, (_, evicted_bytes) = self._pixmap_cache.popitem(last=False)
            self._pixmap_cache_bytes = max(0, self._pixmap_cache_bytes - evicted_bytes)

    def _render_current_frame(self, event_ts: Optional[float] = None) -> None:
        # R09 FIX: ALWAYS bump _render_gen FIRST (before empty/cached/locked early returns)
        # so any earlier in-flight async decode can NEVER overwrite a cached or newly selected frame!
        self._render_gen += 1
        gen = self._render_gen
        self._pending_decode = None

        self.timeline.set_index(self._idx)
        if not self._frames:
            self.viewport.set_pixmap(None, "当日暂无截屏记录（锁屏或静置期间自动休眠）")
            self.lbl_counter.setText("0 / 0")
            self.lbl_caption.setText("--")
            return

        f = self._frames[self._idx]
        f_ts = float(f["ts"])
        rel = str(f.get("rel_path") or "")
        trig = str(f.get("trigger") or "change")
        title = str(f.get("window_title") or "(无窗口标题)")
        exe = str(f.get("exe_name") or "桌面")

        # 6.1: clearly note timestamp delta when jumping to an event whose nearest frame is far away
        delta_note = ""
        if event_ts is not None:
            diff_sec = abs(f_ts - float(event_ts))
            if diff_sec > _NEAREST_WARN_DELTA_SEC:
                if diff_sec >= 60:
                    delta_note = f" [距所选事件 {int(diff_sec // 60)}分{int(diff_sec % 60)}秒 · 缺同期画面]"
                else:
                    delta_note = f" [距所选事件 {int(round(diff_sec))}秒]"

        self.viewport.set_frame_meta(
            format_time(f_ts),
            exe,
            trig,
            trig in ("unlock", "usb", "file_alert"),
        )
        self.lbl_counter.setText(f"{self._idx + 1} / {len(self._frames)}")
        full_caption = f"{title}{delta_note}"
        metrics = QtGui.QFontMetrics(self.lbl_caption.font())
        self.lbl_caption.setText(metrics.elidedText(full_caption, QtCore.Qt.TextElideMode.ElideRight, 380))
        self.lbl_caption.setToolTip(full_caption)

        cached_entry = self._pixmap_cache.get(rel)
        if cached_entry is not None:
            self._pixmap_cache.move_to_end(rel)
            self.viewport.set_pixmap(cached_entry[0], cache_key=rel)
            return

        priv = self._priv_raw
        if priv is None:
            self.viewport.set_pixmap(None, "保管库已锁定")
            return

        # Coalesced scrubbing: keep at most 1 active decode + 1 latest pending decode
        if self._decode_in_flight:
            self._pending_decode = (gen, rel, event_ts)
            return

        self._dispatch_decode(gen, rel)

    def _dispatch_decode(self, gen: int, rel: str) -> None:
        priv = self._priv_raw
        if priv is None or gen != self._render_gen:
            return
        self._decode_in_flight = True
        frames_root = get_data_paths()["frames_dir"].resolve()

        def _decode_work():
            target = (frames_root / rel).resolve()
            target.relative_to(frames_root)
            if not target.is_file():
                return None
            blob = target.read_bytes()
            if target.suffix.lower() == ".jenc":
                jpg_bytes = decrypt_frame_bytes(blob, priv)
            else:
                jpg_bytes = blob
            img = QtGui.QImage.fromData(jpg_bytes, "JPG")
            if img.isNull():
                img = QtGui.QImage.fromData(jpg_bytes)
            return img

        def _finish_queue():
            self._decode_in_flight = False
            pending = self._pending_decode
            self._pending_decode = None
            if pending is not None:
                p_gen, p_rel, _ = pending
                if p_gen == self._render_gen and self._priv_raw is not None:
                    self._dispatch_decode(p_gen, p_rel)

        def _done(img: Optional[QtGui.QImage]):
            if gen == self._render_gen and self._priv_raw is not None:
                if img is None or img.isNull():
                    self.viewport.set_pixmap(None, "画面文件缺失或解密失败")
                else:
                    pm = QtGui.QPixmap.fromImage(img)
                    self._put_pixmap_cache(rel, pm)
                    self.viewport.set_pixmap(pm, cache_key=rel)
            _finish_queue()

        def _err(_msg: str):
            if gen == self._render_gen and self._priv_raw is not None:
                self.viewport.set_pixmap(None, "画面解密失败或文件不可用")
            _finish_queue()

        run_in_worker(_decode_work, _done, _err, parent=self)
