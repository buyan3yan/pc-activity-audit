"""Custom QPainter frame-density timeline scrubber with static layer caching & anomaly markers."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from PySide6 import QtCore, QtGui, QtWidgets

from gui import format_time
from gui.theme import get_theme_colors


class TimelineScrubberWidget(QtWidgets.QWidget):
    indexSelected = QtCore.Signal(int)
    scrubFinished = QtCore.Signal(int)

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self.setMinimumHeight(56)
        self.setMaximumHeight(64)
        self.setMouseTracking(True)
        self.setCursor(QtCore.Qt.CursorShape.SizeHorCursor)

        self._frames: List[Dict[str, Any]] = []
        self._events: List[Dict[str, Any]] = []
        self._idx: int = 0
        self._dragging: bool = False
        self._hover_x: Optional[float] = None
        self._colors: Dict[str, str] = get_theme_colors("light")
        self._data_gen: int = 0
        self._static_cache: Optional[QtGui.QPixmap] = None
        self._static_cache_key: Optional[Tuple[int, int, float, int, str]] = None

    def set_theme_colors(self, colors: Dict[str, str]) -> None:
        self._colors = colors
        self._invalidate_static_cache()
        self.update()

    def set_data(self, frames: List[Dict[str, Any]], events: List[Dict[str, Any]], current_idx: int = 0) -> None:
        self._frames = frames or []
        self._events = events or []
        self._idx = max(0, min(len(self._frames) - 1, current_idx)) if self._frames else 0
        self._data_gen += 1
        self._invalidate_static_cache()
        self.update()

    def set_index(self, idx: int) -> None:
        if not self._frames:
            self._idx = 0
        else:
            self._idx = max(0, min(len(self._frames) - 1, int(idx)))
        self.update()

    def _invalidate_static_cache(self) -> None:
        self._static_cache = None
        self._static_cache_key = None

    def resizeEvent(self, event: QtGui.QResizeEvent) -> None:
        self._invalidate_static_cache()
        super().resizeEvent(event)

    def _nearest_frame_idx(self, ts: float) -> int:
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

    def _x_to_frame_idx(self, x: float) -> int:
        n = len(self._frames)
        if n <= 1:
            return 0
        w = max(1.0, float(self.width()))
        frac = max(0.0, min(1.0, x / w))
        t_min = float(self._frames[0]["ts"])
        t_max = max(t_min + 1.0, float(self._frames[-1]["ts"]))
        if (t_max - t_min) < 60.0:
            return int(round(frac * (n - 1)))
        return self._nearest_frame_idx(t_min + frac * (t_max - t_min))

    def mousePressEvent(self, event: QtGui.QMouseEvent) -> None:
        if event.button() == QtCore.Qt.MouseButton.LeftButton and self._frames:
            self._dragging = True
            idx = self._x_to_frame_idx(event.position().x())
            self._idx = idx
            self.update()
            self.indexSelected.emit(idx)
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event: QtGui.QMouseEvent) -> None:
        rx = max(0.0, min(float(self.width()), event.position().x()))
        self._hover_x = rx
        if self._frames:
            idx = self._x_to_frame_idx(rx)
            if self._dragging:
                if idx != self._idx:
                    self._idx = idx
                    self.indexSelected.emit(idx)
            f = self._frames[idx]
            tip = f"{format_time(float(f['ts']))} · {f.get('exe_name') or '桌面'}"
            QtWidgets.QToolTip.showText(
                self.mapToGlobal(QtCore.QPoint(int(rx), -6)),
                tip,
                self,
            )
        self.update()
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: QtGui.QMouseEvent) -> None:
        if event.button() == QtCore.Qt.MouseButton.LeftButton and self._dragging:
            self._dragging = False
            if self._frames:
                self.scrubFinished.emit(self._idx)
        super().mouseReleaseEvent(event)

    def leaveEvent(self, event: QtCore.QEvent) -> None:
        self._hover_x = None
        QtWidgets.QToolTip.hideText()
        self.update()
        super().leaveEvent(event)

    @staticmethod
    def _parse_color(val: str) -> QtGui.QColor:
        if val.startswith("rgba("):
            parts = [p.strip() for p in val[5:-1].split(",")]
            if len(parts) == 4:
                r, g, b = int(float(parts[0])), int(float(parts[1])), int(float(parts[2]))
                a = int(round(float(parts[3]) * 255))
                return QtGui.QColor(r, g, b, a)
        return QtGui.QColor(val)

    def _ensure_static_layer(self, w: int, h: int, dpr: float) -> QtGui.QPixmap:
        theme_sig = f"{self._colors.get('tl_bg')}|{self._colors.get('tl_bar')}|{self._colors.get('blue')}"
        key = (w, h, round(dpr, 2), self._data_gen, theme_sig)
        if self._static_cache is not None and self._static_cache_key == key:
            return self._static_cache

        pm = QtGui.QPixmap(max(1, int(round(w * dpr))), max(1, int(round(h * dpr))))
        pm.setDevicePixelRatio(dpr)
        pm.fill(QtCore.Qt.GlobalColor.transparent)

        p = QtGui.QPainter(pm)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing, True)

        fw, fh = float(w), float(h)
        bg_col = self._parse_color(self._colors["tl_bg"])
        bar_col = self._parse_color(self._colors["tl_bar"])
        empty_col = self._parse_color(self._colors["tl_empty"])
        red_col = self._parse_color(self._colors["red"])
        orange_col = self._parse_color(self._colors["orange"])
        muted_col = self._parse_color(self._colors["text_3"])

        p.setPen(QtCore.Qt.PenStyle.NoPen)
        p.setBrush(bg_col)
        p.drawRoundedRect(QtCore.QRectF(0, 0, fw, fh), 10.0, 10.0)

        n = len(self._frames)
        if n == 0:
            p.setPen(muted_col)
            font = p.font()
            font.setPointSize(9)
            p.setFont(font)
            p.drawText(QtCore.QRectF(14, 0, fw - 28, fh), QtCore.Qt.AlignmentFlag.AlignVCenter, "当日暂无时间轴记录")
            p.end()
            self._static_cache = pm
            self._static_cache_key = key
            return pm

        buckets = min(110, max(24, int(fw // 7)))
        counts = [0] * buckets
        t_min = float(self._frames[0]["ts"])
        t_max = max(t_min + 1.0, float(self._frames[-1]["ts"]))
        use_index_space = (t_max - t_min) < 60.0

        for i, fr in enumerate(self._frames):
            frac = (i / max(1, n - 1)) if use_index_space else ((float(fr["ts"]) - t_min) / (t_max - t_min))
            b = min(buckets - 1, max(0, int(frac * buckets)))
            counts[b] += 1

        max_c = max(1, max(counts))
        bw = fw / float(buckets)
        for b in range(buckets):
            bh = max(6.0, (counts[b] / float(max_c)) * (fh - 24.0)) if counts[b] > 0 else 3.0
            rx = b * bw + 1.5
            ry = fh - 13.0 - bh
            rw = max(2.5, bw - 3.0)
            p.setBrush(bar_col if counts[b] > 0 else empty_col)
            p.drawRoundedRect(QtCore.QRectF(rx, ry, rw, bh), 2.0, 2.0)

        # Security/anomaly dots on bottom track
        for ev in self._events:
            sev = ev.get("severity", "info")
            if sev not in ("warn", "alert"):
                continue
            ev_ts = float(ev.get("ts", 0.0))
            if use_index_space:
                frac = self._nearest_frame_idx(ev_ts) / float(max(1, n - 1))
            else:
                frac = max(0.0, min(1.0, (ev_ts - t_min) / (t_max - t_min)))
            x = frac * fw
            rad = 3.0 if sev == "alert" else 2.2
            p.setBrush(red_col if sev == "alert" else orange_col)
            p.drawEllipse(QtCore.QPointF(x, fh - 6.0), rad, rad)

        # Time boundary labels
        mono_font = QtGui.QFont("Cascadia Mono", 8)
        mono_font.setStyleHint(QtGui.QFont.StyleHint.Monospace)
        p.setFont(mono_font)
        p.setPen(muted_col)
        p.drawText(QtCore.QRectF(8, 2, 100, 14), QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignTop, format_time(t_min))
        p.drawText(QtCore.QRectF(fw - 108, 2, 100, 14), QtCore.Qt.AlignmentFlag.AlignRight | QtCore.Qt.AlignmentFlag.AlignTop, format_time(t_max))
        p.end()

        self._static_cache = pm
        self._static_cache_key = key
        return pm

    def paintEvent(self, event: QtGui.QPaintEvent) -> None:
        w = self.width()
        h = self.height()
        if w <= 2 or h <= 2:
            return

        dpr = float(self.devicePixelRatioF() or 1.0)
        static_pm = self._ensure_static_layer(w, h, dpr)

        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing, True)
        painter.drawPixmap(0, 0, static_pm)

        n = len(self._frames)
        if n == 0:
            return

        fw, fh = float(w), float(h)
        t_min = float(self._frames[0]["ts"])
        t_max = max(t_min + 1.0, float(self._frames[-1]["ts"]))
        use_index_space = (t_max - t_min) < 60.0

        blue_col = self._parse_color(self._colors["blue"])
        if use_index_space:
            cur_frac = self._idx / float(max(1, n - 1))
        else:
            cur_frac = max(0.0, min(1.0, (float(self._frames[self._idx]["ts"]) - t_min) / (t_max - t_min)))
        px = max(5.0, min(fw - 5.0, cur_frac * fw))
        painter.setPen(QtCore.Qt.PenStyle.NoPen)
        painter.setBrush(blue_col)
        painter.drawRect(QtCore.QRectF(px - 1.0, 2.0, 2.0, fh - 4.0))

        painter.setPen(QtGui.QPen(QtGui.QColor("#FFFFFF"), 1.5))
        painter.setBrush(blue_col)
        painter.drawEllipse(QtCore.QPointF(px, 8.0), 4.5, 4.5)

        if self._hover_x is not None:
            painter.setPen(QtCore.Qt.PenStyle.NoPen)
            painter.setBrush(QtGui.QColor(134, 134, 139, 90))
            painter.drawRect(QtCore.QRectF(self._hover_x, 0.0, 1.0, fh))
