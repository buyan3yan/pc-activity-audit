"""View 1: Timeline Replay (aspect-preserving .jenc RAM viewport, scrubber, playback & event inspector)."""
from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional

from PySide6 import QtCore, QtGui, QtWidgets

from gui import format_time, get_data_paths, run_in_worker
from gui.theme import get_theme_colors
from gui.timeline_widget import TimelineScrubberWidget
from vault_crypto import decrypt_frame_bytes


class _ViewportWidget(QtWidgets.QFrame):
    clicked = QtCore.Signal()

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self.setObjectName("ViewportBox")
        self.setMinimumHeight(260)
        self.setSizePolicy(QtWidgets.QSizePolicy.Policy.Expanding, QtWidgets.QSizePolicy.Policy.Expanding)
        self.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)

        self._pixmap: Optional[QtGui.QPixmap] = None
        self._empty_text = "当日暂无截屏记录（锁屏或静置期间自动休眠）"

        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)

        # Floating top overlay bar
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
        self.lbl_time.setStyleSheet("color: #F5F5F7; font-family: 'Cascadia Mono', 'Consolas', monospace; font-size: 12px; border: none; background: transparent;")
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

    def set_pixmap(self, pm: Optional[QtGui.QPixmap], empty_msg: str = "") -> None:
        self._pixmap = pm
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
        if self._pixmap is not None and not self._pixmap.isNull():
            scaled = self._pixmap.scaled(
                rect.size(),
                QtCore.Qt.AspectRatioMode.KeepAspectRatio,
                QtCore.Qt.TransformationMode.SmoothTransformation,
            )
            x = rect.x() + (rect.width() - scaled.width()) // 2
            y = rect.y() + (rect.height() - scaled.height()) // 2
            painter.drawPixmap(x, y, scaled)
        else:
            painter.setPen(QtGui.QColor("#A1A1A6"))
            painter.drawText(rect, QtCore.Qt.AlignmentFlag.AlignCenter | QtCore.Qt.TextFlag.TextWordWrap, self._empty_text)


class _EventItemWidget(QtWidgets.QWidget):
    def __init__(self, ev: Dict[str, Any], colors: Dict[str, str], parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        hl = QtWidgets.QHBoxLayout(self)
        hl.setContentsMargins(8, 7, 8, 7)
        hl.setSpacing(8)

        sev = str(ev.get("severity") or "info")
        dot_col = colors["red"] if sev == "alert" else (colors["orange"] if sev == "warn" else colors["text_3"])
        dot = QtWidgets.QLabel()
        dot.setFixedSize(7, 7)
        dot.setStyleSheet(f"background-color: {dot_col}; border-radius: 3.5px;")
        dot_wrap = QtWidgets.QVBoxLayout()
        dot_wrap.setContentsMargins(0, 5, 0, 0)
        dot_wrap.addWidget(dot)
        dot_wrap.addStretch(1)
        hl.addLayout(dot_wrap)

        vl = QtWidgets.QVBoxLayout()
        vl.setContentsMargins(0, 0, 0, 0)
        vl.setSpacing(2)

        top = QtWidgets.QHBoxLayout()
        ts_lbl = QtWidgets.QLabel(format_time(float(ev.get("ts", 0.0))))
        ts_lbl.setStyleSheet(f"color: {colors['text_3']}; font-family: 'Cascadia Mono', 'Consolas', monospace; font-size: 11px;")
        type_lbl = QtWidgets.QLabel(str(ev.get("event_type") or ""))
        type_lbl.setStyleSheet(f"color: {colors['text_3']}; font-size: 11px;")
        top.addWidget(ts_lbl)
        top.addStretch(1)
        top.addWidget(type_lbl)
        vl.addLayout(top)

        sum_lbl = QtWidgets.QLabel(str(ev.get("summary") or ""))
        sum_lbl.setWordWrap(True)
        sum_lbl.setStyleSheet(f"color: {colors['text']}; font-size: 12.5px; font-weight: 500;")
        vl.addWidget(sum_lbl)

        det = str(ev.get("detail") or "").strip()
        if det:
            det_lbl = QtWidgets.QLabel(det[:140] + ("..." if len(det) > 140 else ""))
            det_lbl.setWordWrap(True)
            det_lbl.setStyleSheet(f"color: {colors['text_3']}; font-size: 11px;")
            vl.addWidget(det_lbl)

        hl.addLayout(vl, 1)


class ReplayView(QtWidgets.QWidget):
    zoomRequested = QtCore.Signal(QtGui.QPixmap)

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self._frames: List[Dict[str, Any]] = []
        self._events: List[Dict[str, Any]] = []
        self._alert_frame_idxs: List[int] = []
        self._idx: int = 0
        self._cat: str = "all"
        self._speed_ms: int = 450
        self._priv_raw: Optional[bytes] = None
        self._colors: Dict[str, str] = get_theme_colors("light")
        self._render_gen: int = 0
        self._pixmap_cache: OrderedDict[str, QtGui.QPixmap] = OrderedDict()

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

        # Floating Scrubber Card
        scrub_card = QtWidgets.QFrame()
        scrub_card.setObjectName("ScrubberCard")
        sl = QtWidgets.QVBoxLayout(scrub_card)
        sl.setContentsMargins(14, 12, 14, 12)
        sl.setSpacing(10)

        self.timeline = TimelineScrubberWidget()
        self.timeline.indexSelected.connect(self._on_scrub_index)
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

        # Speed Segmented Control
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

        # Right Event Inspector (332px)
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

        self.event_list = QtWidgets.QListWidget()
        self.event_list.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        self.event_list.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.event_list.setVerticalScrollMode(QtWidgets.QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.event_list.itemClicked.connect(self._on_event_clicked)
        il.addWidget(self.event_list, 1)

        root.addWidget(inspector)

        # Button wiring
        self.btn_play.clicked.connect(self.toggle_play)
        self.btn_step_back.clicked.connect(lambda: (self.stop_play(), self.step_frame(-1)))
        self.btn_step_fwd.clicked.connect(lambda: (self.stop_play(), self.step_frame(1)))
        self.btn_prev_alert.clicked.connect(self.jump_prev_alert)
        self.btn_next_alert.clicked.connect(self.jump_next_alert)

    def set_theme_colors(self, colors: Dict[str, str]) -> None:
        self._colors = colors
        self.timeline.set_theme_colors(colors)
        self._render_event_feed()

    def set_priv_key(self, priv_raw: Optional[bytes]) -> None:
        self._priv_raw = priv_raw
        if priv_raw is None:
            self.clear_cache()

    def clear_cache(self) -> None:
        self.stop_play()
        self._render_gen += 1
        self._pixmap_cache.clear()
        self.viewport.set_pixmap(None)

    def set_day_data(
        self,
        frames: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        target_ts: Optional[float] = None,
    ) -> None:
        self.stop_play()
        self._frames = frames or []
        self._events = events or []

        self._alert_frame_idxs = []
        if self._frames:
            seen: set[int] = set()
            for ev in self._events:
                if ev.get("severity") in ("warn", "alert"):
                    fi = self.nearest_frame_idx(float(ev["ts"]))
                    if fi not in seen:
                        seen.add(fi)
                        self._alert_frame_idxs.append(fi)
            self._alert_frame_idxs.sort()
            self._idx = self.nearest_frame_idx(target_ts) if target_ts is not None else (len(self._frames) - 1)
        else:
            self._idx = 0

        self.timeline.set_data(self._frames, self._events, self._idx)
        self._render_event_feed()
        self._render_current_frame()

    def jump_to_ts(self, ts: float) -> None:
        if not self._frames:
            return
        self.stop_play()
        self._idx = self.nearest_frame_idx(ts)
        self._render_current_frame()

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
        self._idx = max(0, min(len(self._frames) - 1, self._idx + delta))
        self._render_current_frame()

    def jump_prev_alert(self) -> None:
        self.stop_play()
        prev = [i for i in self._alert_frame_idxs if i < self._idx]
        if prev:
            self._idx = prev[-1]
            self._render_current_frame()

    def jump_next_alert(self) -> None:
        self.stop_play()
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
        self._idx = idx
        self._render_current_frame()

    def _on_viewport_clicked(self) -> None:
        pm = self.viewport.current_pixmap()
        if pm is not None and not pm.isNull():
            self.zoomRequested.emit(pm)

    def _on_event_clicked(self, item: QtWidgets.QListWidgetItem) -> None:
        ts = item.data(QtCore.Qt.ItemDataRole.UserRole)
        if ts is not None:
            self.jump_to_ts(float(ts))

    def _render_event_feed(self) -> None:
        self.event_list.clear()
        filtered = [e for e in self._events if self._cat == "all" or e.get("category") == self._cat]
        self.lbl_ev_count.setText(f"{len(filtered)} 项")
        if not filtered:
            item = QtWidgets.QListWidgetItem("当前筛选条件下暂无记录")
            item.setFlags(QtCore.Qt.ItemFlag.NoItemFlags)
            item.setTextAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
            self.event_list.addItem(item)
            return

        for ev in filtered:
            item = QtWidgets.QListWidgetItem()
            item.setData(QtCore.Qt.ItemDataRole.UserRole, float(ev.get("ts", 0.0)))
            w = _EventItemWidget(ev, self._colors)
            item.setSizeHint(w.sizeHint())
            self.event_list.addItem(item)
            self.event_list.setItemWidget(item, w)

    def _render_current_frame(self) -> None:
        self.timeline.set_index(self._idx)
        if not self._frames:
            self.viewport.set_pixmap(None, "当日暂无截屏记录（锁屏或静置期间自动休眠）")
            self.lbl_counter.setText("0 / 0")
            self.lbl_caption.setText("--")
            return

        f = self._frames[self._idx]
        rel = str(f.get("rel_path") or "")
        trig = str(f.get("trigger") or "change")
        title = str(f.get("window_title") or "(无窗口标题)")
        exe = str(f.get("exe_name") or "桌面")

        self.viewport.set_frame_meta(
            format_time(float(f["ts"])),
            exe,
            trig,
            trig in ("unlock", "usb", "file_alert"),
        )
        self.lbl_counter.setText(f"{self._idx + 1} / {len(self._frames)}")
        metrics = QtGui.QFontMetrics(self.lbl_caption.font())
        self.lbl_caption.setText(metrics.elidedText(title, QtCore.Qt.TextElideMode.ElideRight, 340))
        self.lbl_caption.setToolTip(title)

        cached = self._pixmap_cache.get(rel)
        if cached is not None:
            self._pixmap_cache.move_to_end(rel)
            self.viewport.set_pixmap(cached)
            return

        priv = self._priv_raw
        if priv is None:
            self.viewport.set_pixmap(None, "保管库已锁定")
            return

        self._render_gen += 1
        gen = self._render_gen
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

        def _done(img: Optional[QtGui.QImage]):
            if gen != self._render_gen:
                return
            if img is None or img.isNull():
                self.viewport.set_pixmap(None, "画面文件缺失或解密失败")
                return
            pm = QtGui.QPixmap.fromImage(img)
            self._pixmap_cache[rel] = pm
            while len(self._pixmap_cache) > 32:
                self._pixmap_cache.popitem(last=False)
            self.viewport.set_pixmap(pm)

        def _err(_msg: str):
            if gen == self._render_gen:
                self.viewport.set_pixmap(None, "画面解密失败或文件不可用")

        run_in_worker(_decode_work, _done, _err, parent=self)
