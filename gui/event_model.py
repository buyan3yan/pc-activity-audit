"""High-performance QAbstractListModel + QStyledItemDelegate for event & alert feeds (zero per-row QWidgets)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from PySide6 import QtCore, QtGui, QtWidgets

from gui import format_datetime, format_time
from gui.theme import get_theme_colors

ROLE_ROW_DICT = QtCore.Qt.ItemDataRole.UserRole + 1
ROLE_JUMP_PAYLOAD = QtCore.Qt.ItemDataRole.UserRole + 2


class EventFeedModel(QtCore.QAbstractListModel):
    """Lightweight list model storing immutable event/night rows without creating child QWidgets."""

    def __init__(self, show_date: bool = False, parent: Optional[QtCore.QObject] = None):
        super().__init__(parent)
        self._rows: List[Dict[str, Any]] = []
        self._show_date = show_date

    def rowCount(self, parent: QtCore.QModelIndex = QtCore.QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._rows)

    def data(self, index: QtCore.QModelIndex, role: int = QtCore.Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = index.row()
        if row < 0 or row >= len(self._rows):
            return None
        ev = self._rows[row]
        if role == ROLE_ROW_DICT:
            return ev
        if role == ROLE_JUMP_PAYLOAD:
            return (str(ev.get("day") or ""), float(ev.get("ts", 0.0)))
        if role == QtCore.Qt.ItemDataRole.DisplayRole:
            ts_str = format_datetime(float(ev.get("ts", 0.0))) if self._show_date else format_time(float(ev.get("ts", 0.0)))
            return f"{ts_str} {ev.get('event_type', '')} {ev.get('summary', '')}"
        if role == QtCore.Qt.ItemDataRole.ToolTipRole:
            det = str(ev.get("detail") or "").strip()
            summ = str(ev.get("summary") or "")
            return f"{summ}\n{det}" if det else summ
        return None

    def set_rows(self, rows: List[Dict[str, Any]]) -> None:
        self.beginResetModel()
        self._rows = list(rows or [])
        self.endResetModel()

    def append_rows(self, more_rows: List[Dict[str, Any]]) -> None:
        if not more_rows:
            return
        start = len(self._rows)
        end = start + len(more_rows) - 1
        self.beginInsertRows(QtCore.QModelIndex(), start, end)
        self._rows.extend(more_rows)
        self.endInsertRows()

    def clear(self) -> None:
        if not self._rows:
            return
        self.beginResetModel()
        self._rows = []
        self.endResetModel()

    def row_at(self, row: int) -> Optional[Dict[str, Any]]:
        if 0 <= row < len(self._rows):
            return self._rows[row]
        return None

    def all_rows(self) -> List[Dict[str, Any]]:
        return self._rows


class EventFeedDelegate(QtWidgets.QStyledItemDelegate):
    """Uniform-height QPainter delegate for crisp Apple-style event rows (0 child widgets)."""

    ROW_HEIGHT = 64

    def __init__(self, show_date: bool = False, parent: Optional[QtCore.QObject] = None):
        super().__init__(parent)
        self._show_date = show_date
        self._colors: Dict[str, str] = get_theme_colors("light")
        self._mono_font = QtGui.QFont("Cascadia Mono", 8)
        self._mono_font.setStyleHint(QtGui.QFont.StyleHint.Monospace)
        self._tag_font = QtGui.QFont("Segoe UI Variable", 8)
        self._sum_font = QtGui.QFont("Segoe UI Variable", 9)
        self._sum_font.setWeight(QtGui.QFont.Weight.Medium)
        self._det_font = QtGui.QFont("Segoe UI Variable", 8)

    def set_theme_colors(self, colors: Dict[str, str]) -> None:
        self._colors = colors

    def sizeHint(self, option: QtWidgets.QStyleOptionViewItem, index: QtCore.QModelIndex) -> QtCore.QSize:
        return QtCore.QSize(max(120, option.rect.width()), self.ROW_HEIGHT)

    def paint(
        self,
        painter: QtGui.QPainter,
        option: QtWidgets.QStyleOptionViewItem,
        index: QtCore.QModelIndex,
    ) -> None:
        ev = index.data(ROLE_ROW_DICT)
        if not isinstance(ev, dict):
            return

        painter.save()
        painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing, True)
        rect = option.rect

        # Subtle Apple-style hover / selected rounded pill background
        is_sel = bool(option.state & QtWidgets.QStyle.StateFlag.State_Selected)
        is_hov = bool(option.state & QtWidgets.QStyle.StateFlag.State_MouseOver)
        if is_sel:
            bg = QtGui.QColor(self._colors["blue_soft"])
            painter.setPen(QtCore.Qt.PenStyle.NoPen)
            painter.setBrush(bg)
            painter.drawRoundedRect(rect.adjusted(4, 2, -4, -2), 9, 9)
        elif is_hov:
            bg = QtGui.QColor(self._colors["surface_2"])
            painter.setPen(QtCore.Qt.PenStyle.NoPen)
            painter.setBrush(bg)
            painter.drawRoundedRect(rect.adjusted(4, 2, -4, -2), 9, 9)

        sev = str(ev.get("severity") or "info")
        if sev == "alert":
            dot_col = QtGui.QColor(self._colors["red"])
        elif sev == "warn":
            dot_col = QtGui.QColor(self._colors["orange"])
        else:
            dot_col = QtGui.QColor(self._colors["text_3"])

        # Status dot
        painter.setPen(QtCore.Qt.PenStyle.NoPen)
        painter.setBrush(dot_col)
        painter.drawEllipse(QtCore.QPointF(rect.left() + 14.5, rect.top() + 15.5), 3.5, 3.5)

        left_x = rect.left() + 26
        right_x = rect.right() - 10
        avail_w = max(40, right_x - left_x)

        # Row 1: Timestamp (left) + Event type tag (right)
        ts_val = float(ev.get("ts", 0.0))
        ts_txt = format_datetime(ts_val) if self._show_date else format_time(ts_val)
        tag_txt = str(ev.get("event_type") or "")

        painter.setPen(QtGui.QColor(self._colors["text_3"]))
        painter.setFont(self._mono_font)
        painter.drawText(
            QtCore.QRect(left_x, rect.top() + 6, avail_w, 16),
            QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignVCenter,
            ts_txt,
        )
        painter.setFont(self._tag_font)
        fm_tag = QtGui.QFontMetrics(self._tag_font)
        tag_elided = fm_tag.elidedText(tag_txt, QtCore.Qt.TextElideMode.ElideRight, max(50, avail_w // 2))
        painter.drawText(
            QtCore.QRect(left_x, rect.top() + 6, avail_w, 16),
            QtCore.Qt.AlignmentFlag.AlignRight | QtCore.Qt.AlignmentFlag.AlignVCenter,
            tag_elided,
        )

        # Row 2: Summary (primary text, elided cleanly)
        summ = str(ev.get("summary") or "")
        painter.setPen(QtGui.QColor(self._colors["text"]))
        painter.setFont(self._sum_font)
        fm_sum = QtGui.QFontMetrics(self._sum_font)
        sum_elided = fm_sum.elidedText(summ, QtCore.Qt.TextElideMode.ElideRight, avail_w)
        painter.drawText(
            QtCore.QRect(left_x, rect.top() + 23, avail_w, 19),
            QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignVCenter,
            sum_elided,
        )

        # Row 3: Optional detail (secondary muted line)
        det = str(ev.get("detail") or "").strip()
        if det:
            painter.setPen(QtGui.QColor(self._colors["text_3"]))
            painter.setFont(self._det_font)
            fm_det = QtGui.QFontMetrics(self._det_font)
            det_elided = fm_det.elidedText(det, QtCore.Qt.TextElideMode.ElideMiddle, avail_w)
            painter.drawText(
                QtCore.QRect(left_x, rect.top() + 42, avail_w, 16),
                QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignVCenter,
                det_elided,
            )

        painter.restore()
