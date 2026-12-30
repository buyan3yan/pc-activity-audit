"""Custom QPainter 24-hour Screen Time bar chart and Top 15 application usage bars."""
from __future__ import annotations

import datetime
import math
from typing import Any, Dict, List, Optional, Tuple

from PySide6 import QtCore, QtGui, QtWidgets

from gui import format_duration
from gui.theme import get_theme_colors


def compute_hourly_minutes(day: str, spans: List[Dict[str, Any]]) -> Tuple[List[float], float]:
    """Accurately clip & distribute active spans across the 24 local hour buckets of `day` (fixes R06a/R06b/R07).

    Merges overlapping intervals before summing so double-counting never occurs, and handles cross-hour
    and cross-midnight spans accurately. Returns (hrs_24_minutes, total_active_seconds).
    """
    hrs = [0.0] * 24
    if not day or not spans:
        return hrs, 0.0
    try:
        base_dt = datetime.datetime.strptime(day, "%Y-%m-%d")
    except ValueError:
        return hrs, 0.0

    day_start = base_dt.timestamp()
    day_end = (base_dt + datetime.timedelta(days=1)).timestamp()
    if day_end <= day_start:
        return hrs, 0.0

    # Collect valid active intervals clipped to [day_start, day_end]
    intervals: List[Tuple[float, float]] = []
    for sp in spans:
        if sp.get("is_idle") or sp.get("is_locked"):
            continue
        s = float(sp.get("start_ts", 0.0))
        e = float(sp.get("end_ts", s))
        if e <= s:
            continue
        cs = max(s, day_start)
        ce = min(e, day_end)
        if ce > cs:
            intervals.append((cs, ce))

    if not intervals:
        return hrs, 0.0

    # Merge overlapping intervals
    intervals.sort(key=lambda x: x[0])
    merged: List[Tuple[float, float]] = [intervals[0]]
    for cs, ce in intervals[1:]:
        ps, pe = merged[-1]
        if cs <= pe:
            if ce > pe:
                merged[-1] = (ps, ce)
        else:
            merged.append((cs, ce))

    # Build exact local hour boundaries [h_start, h_end) (DST-safe)
    hour_bounds: List[Tuple[float, float]] = []
    for h in range(24):
        hs = (base_dt + datetime.timedelta(hours=h)).timestamp()
        he = (base_dt + datetime.timedelta(hours=h + 1)).timestamp()
        hour_bounds.append((hs, he))

    total_sec = 0.0
    for cs, ce in merged:
        total_sec += (ce - cs)
        for h, (hs, he) in enumerate(hour_bounds):
            if he <= cs:
                continue
            if hs >= ce:
                break
            ov = min(ce, he) - max(cs, hs)
            if ov > 0.0:
                hrs[h] += ov / 60.0

    return hrs, total_sec


class HourlyBarChartWidget(QtWidgets.QWidget):
    hourClicked = QtCore.Signal(str, float)  # (day, target_ts)

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self.setMinimumHeight(176)
        self.setMaximumHeight(200)
        self.setMouseTracking(True)
        self.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)

        self._day: str = ""
        self._hours: List[float] = [0.0] * 24
        self._hover_hr: int = -1
        self._colors: Dict[str, str] = get_theme_colors("light")

    def set_theme_colors(self, colors: Dict[str, str]) -> None:
        self._colors = colors
        self.update()

    def set_spans(self, day: str, spans: List[Dict[str, Any]]) -> None:
        self._day = day
        hrs, _ = compute_hourly_minutes(day, spans or [])
        self._hours = hrs
        self.update()

    def set_hourly_minutes(self, day: str, hours: List[float]) -> None:
        self._day = day
        if hours and len(hours) == 24:
            self._hours = [float(x) for x in hours]
        else:
            self._hours = [0.0] * 24
        self.update()

    def _plot_rect(self) -> QtCore.QRectF:
        return QtCore.QRectF(42.0, 10.0, max(24.0, float(self.width()) - 52.0), max(24.0, float(self.height()) - 34.0))

    def _hr_at_x(self, x: float) -> int:
        pr = self._plot_rect()
        if not pr.contains(x, pr.center().y()):
            return -1
        idx = int(((x - pr.left()) / max(1.0, pr.width())) * 24.0)
        return max(0, min(23, idx))

    def mouseMoveEvent(self, event: QtGui.QMouseEvent) -> None:
        hr = self._hr_at_x(event.position().x())
        if hr != self._hover_hr:
            self._hover_hr = hr
            self.update()
        if hr >= 0:
            mins = self._hours[hr]
            night_tag = " (夜间)" if hr < 7 else ""
            tip = f"{hr:02d}:00 – {hr:02d}:59 · 活跃 {mins:.1f} 分钟{night_tag}"
            QtWidgets.QToolTip.showText(event.globalPosition().toPoint(), tip, self)
        else:
            QtWidgets.QToolTip.hideText()
        super().mouseMoveEvent(event)

    def leaveEvent(self, event: QtCore.QEvent) -> None:
        self._hover_hr = -1
        QtWidgets.QToolTip.hideText()
        self.update()
        super().leaveEvent(event)

    def mousePressEvent(self, event: QtGui.QMouseEvent) -> None:
        if event.button() == QtCore.Qt.MouseButton.LeftButton and self._day:
            hr = self._hr_at_x(event.position().x())
            if hr >= 0:
                try:
                    dt = datetime.datetime.strptime(f"{self._day} {hr:02d}:00:00", "%Y-%m-%d %H:%M:%S")
                    self.hourClicked.emit(self._day, dt.timestamp())
                except Exception:
                    pass
        super().mousePressEvent(event)

    @staticmethod
    def _parse_color(val: str) -> QtGui.QColor:
        if val.startswith("rgba("):
            parts = [p.strip() for p in val[5:-1].split(",")]
            if len(parts) == 4:
                return QtGui.QColor(int(float(parts[0])), int(float(parts[1])), int(float(parts[2])), int(round(float(parts[3]) * 255)))
        return QtGui.QColor(val)

    def paintEvent(self, event: QtGui.QPaintEvent) -> None:
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing, True)

        pr = self._plot_rect()
        max_min = max(15, int(math.ceil(max(self._hours or [0.0]) / 15.0) * 15))

        blue_col = self._parse_color(self._colors["blue"])
        red_col = self._parse_color(self._colors["red"])
        empty_col = self._parse_color(self._colors["tl_empty"])
        line_col = self._parse_color(self._colors["line_strong"])
        muted_col = self._parse_color(self._colors["text_3"])

        # Night zone highlight (00:00 - 07:00)
        night_w = pr.width() * (7.0 / 24.0)
        painter.setPen(QtCore.Qt.PenStyle.NoPen)
        painter.setBrush(QtGui.QColor(255, 59, 48, 16))
        painter.drawRoundedRect(QtCore.QRectF(pr.left(), pr.top(), night_w, pr.height()), 8.0, 8.0)

        # Horizontal grid + Y labels
        mono = QtGui.QFont("Cascadia Mono", 8)
        painter.setFont(mono)
        for frac, lbl in ((0.0, f"{max_min}m"), (0.5, f"{max_min // 2}m"), (1.0, "0")):
            y = pr.top() + frac * pr.height()
            pen = QtGui.QPen(line_col, 1.0)
            pen.setStyle(QtCore.Qt.PenStyle.SolidLine if frac == 1.0 else QtCore.Qt.PenStyle.DashLine)
            painter.setPen(pen)
            painter.drawLine(QtCore.QPointF(pr.left(), y), QtCore.QPointF(pr.right(), y))

            painter.setPen(muted_col)
            painter.drawText(
                QtCore.QRectF(0.0, y - 8.0, pr.left() - 6.0, 16.0),
                QtCore.Qt.AlignmentFlag.AlignRight | QtCore.Qt.AlignmentFlag.AlignVCenter,
                lbl,
            )

        # 24 bars + X labels
        col_w = pr.width() / 24.0
        for hr in range(24):
            mins = self._hours[hr]
            cx = pr.left() + hr * col_w
            bar_w = min(24.0, max(4.0, col_w - 5.0))
            bx = cx + (col_w - bar_w) / 2.0

            if mins > 0:
                bh = max(5.0, min(pr.height(), (mins / float(max_min)) * pr.height()))
                col = QtGui.QColor(red_col if hr < 7 else blue_col)
                col.setAlpha(255 if hr == self._hover_hr else 225)
            else:
                bh = 4.0
                col = empty_col

            by = pr.bottom() - bh
            painter.setPen(QtCore.Qt.PenStyle.NoPen)
            painter.setBrush(col)
            painter.drawRoundedRect(QtCore.QRectF(bx, by, bar_w, bh), 4.0, 4.0)

            if hr % 3 == 0:
                painter.setPen(muted_col)
                painter.drawText(
                    QtCore.QRectF(cx - 8.0, pr.bottom() + 4.0, col_w + 16.0, 18.0),
                    QtCore.Qt.AlignmentFlag.AlignCenter,
                    f"{hr:02d}时",
                )


class AppUsageBarsWidget(QtWidgets.QWidget):
    """Top 15 application horizontal usage progress bars."""

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self._layout = QtWidgets.QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(10)

    def set_app_stats(self, app_stats: List[Dict[str, Any]]) -> None:
        while self._layout.count():
            item = self._layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()

        top = (app_stats or [])[:15]
        if not top:
            empty = QtWidgets.QLabel("当日暂无应用时长统计")
            empty.setObjectName("MutedLabel")
            empty.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
            empty.setMinimumHeight(100)
            self._layout.addWidget(empty)
            self._layout.addStretch(1)
            return

        max_sec = max(1.0, float(top[0].get("total_sec", 1.0)))
        for row_data in top:
            exe = str(row_data.get("exe_name") or "")
            sec = float(row_data.get("total_sec") or 0.0)
            row = QtWidgets.QWidget()
            hl = QtWidgets.QHBoxLayout(row)
            hl.setContentsMargins(0, 0, 0, 0)
            hl.setSpacing(12)

            lbl_name = QtWidgets.QLabel(exe)
            lbl_name.setFixedWidth(140)
            lbl_name.setToolTip(exe)
            metrics = QtGui.QFontMetrics(lbl_name.font())
            lbl_name.setText(metrics.elidedText(exe, QtCore.Qt.TextElideMode.ElideRight, 138))

            bar = QtWidgets.QProgressBar()
            bar.setRange(0, 1000)
            bar.setValue(max(10, int(round((sec / max_sec) * 1000.0))))
            bar.setTextVisible(False)
            bar.setFixedHeight(8)

            lbl_dur = QtWidgets.QLabel(format_duration(sec))
            lbl_dur.setObjectName("MonoLabel")
            lbl_dur.setFixedWidth(78)
            lbl_dur.setAlignment(QtCore.Qt.AlignmentFlag.AlignRight | QtCore.Qt.AlignmentFlag.AlignVCenter)

            hl.addWidget(lbl_name)
            hl.addWidget(bar, 1)
            hl.addWidget(lbl_dur)
            self._layout.addWidget(row)

        self._layout.addStretch(1)
