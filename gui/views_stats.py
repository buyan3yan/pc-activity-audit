"""View 4: Screen Time Statistics (24h chart, Top 15 apps, clickable window spans table)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from PySide6 import QtCore, QtWidgets

from gui import format_duration, format_time
from gui.chart_widget import AppUsageBarsWidget, HourlyBarChartWidget
from gui.theme import get_theme_colors


class StatsView(QtWidgets.QWidget):
    jumpToTimestamp = QtCore.Signal(str, float)  # (day, ts)

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self._day: str = ""
        self._spans: List[Dict[str, Any]] = []
        self._pending_table_rows: Optional[List[Dict[str, Any]]] = None
        self._build_ui()

    def _build_ui(self) -> None:
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)

        content = QtWidgets.QWidget()
        content.setObjectName("ScrollContent")
        cl = QtWidgets.QVBoxLayout(content)
        cl.setContentsMargins(26, 22, 26, 30)
        cl.setSpacing(16)

        # Header
        head = QtWidgets.QHBoxLayout()
        h1 = QtWidgets.QLabel("屏幕使用统计")
        h1.setObjectName("TitleH1")
        self.lbl_active_total = QtWidgets.QLabel("所选日期活跃时长 --")
        self.lbl_active_total.setObjectName("MonoLabel")
        self.lbl_active_total.setStyleSheet("font-size: 13.5px; font-weight: 500;")
        head.addWidget(h1)
        head.addStretch(1)
        head.addWidget(self.lbl_active_total)
        cl.addLayout(head)

        # 24h Distribution Card
        chart_card = QtWidgets.QFrame()
        chart_card.setObjectName("AppleCard")
        chl = QtWidgets.QVBoxLayout(chart_card)
        chl.setContentsMargins(18, 16, 18, 14)
        chl.setSpacing(10)
        ch_top = QtWidgets.QHBoxLayout()
        ch_t = QtWidgets.QLabel("24 小时活跃分布")
        ch_t.setObjectName("CardTitle")
        ch_sub = QtWidgets.QLabel("点击柱条定位至该时段 · 红色表示 00:00–07:00 夜间时段")
        ch_sub.setObjectName("MutedLabel")
        ch_top.addWidget(ch_t)
        ch_top.addStretch(1)
        ch_top.addWidget(ch_sub)
        chl.addLayout(ch_top)

        self.hourly_chart = HourlyBarChartWidget()
        self.hourly_chart.hourClicked.connect(self.jumpToTimestamp.emit)
        chl.addWidget(self.hourly_chart)
        cl.addWidget(chart_card)

        # Bottom Split: Top 15 Apps + Window Spans Table
        split = QtWidgets.QHBoxLayout()
        split.setSpacing(16)

        apps_card = QtWidgets.QFrame()
        apps_card.setObjectName("AppleCard")
        al = QtWidgets.QVBoxLayout(apps_card)
        al.setContentsMargins(18, 16, 18, 16)
        al.setSpacing(12)
        at_row = QtWidgets.QHBoxLayout()
        at = QtWidgets.QLabel("常用应用程序")
        at.setObjectName("CardTitle")
        asub = QtWidgets.QLabel("前 15 项")
        asub.setObjectName("MutedLabel")
        at_row.addWidget(at)
        at_row.addStretch(1)
        at_row.addWidget(asub)
        al.addLayout(at_row)

        self.app_bars = AppUsageBarsWidget()
        al.addWidget(self.app_bars, 1)

        spans_card = QtWidgets.QFrame()
        spans_card.setObjectName("AppleCard")
        sl = QtWidgets.QVBoxLayout(spans_card)
        sl.setContentsMargins(18, 16, 18, 16)
        sl.setSpacing(12)
        st_row = QtWidgets.QHBoxLayout()
        st = QtWidgets.QLabel("窗口切换明细")
        st.setObjectName("CardTitle")
        ssub = QtWidgets.QLabel("点击行定位至回放")
        ssub.setObjectName("MutedLabel")
        st_row.addWidget(st)
        st_row.addStretch(1)
        st_row.addWidget(ssub)
        sl.addLayout(st_row)

        self.table = QtWidgets.QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["时间", "时长", "应用", "窗口标题"])
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setMinimumHeight(340)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.table.cellClicked.connect(self._on_row_clicked)
        sl.addWidget(self.table, 1)

        split.addWidget(apps_card, 11)
        split.addWidget(spans_card, 11)
        cl.addLayout(split, 1)

        scroll.setWidget(content)
        outer.addWidget(scroll)

    def set_theme_colors(self, colors: Dict[str, str]) -> None:
        self.hourly_chart.set_theme_colors(colors)

    def set_today_active_sec(self, sec: int, day: str = "") -> None:
        prefix = f"{day} 活跃时长 " if day else "所选日期活跃时长 "
        self.lbl_active_total.setText(f"{prefix}{format_duration(sec)}")

    def clear_data(self) -> None:
        self._day = ""
        self._spans = []
        self._pending_table_rows = None
        self.hourly_chart.set_hourly_minutes("", [0.0] * 24)
        self.app_bars.set_app_stats([])
        self.table.setRowCount(0)
        self.lbl_active_total.setText("所选日期活跃时长 --")

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._pending_table_rows is not None:
            self._populate_table(self._pending_table_rows)
            self._pending_table_rows = None

    def _populate_table(self, rows: List[Dict[str, Any]]) -> None:
        self.table.setUpdatesEnabled(False)
        try:
            self.table.setRowCount(len(rows))
            for row_idx, sp in enumerate(rows):
                start_ts = float(sp.get("start_ts", 0.0))
                end_ts = float(sp.get("end_ts", start_ts))
                it_time = QtWidgets.QTableWidgetItem(format_time(start_ts))
                it_time.setData(QtCore.Qt.ItemDataRole.UserRole, start_ts)
                it_dur = QtWidgets.QTableWidgetItem(format_duration(max(0.0, end_ts - start_ts)))
                it_exe = QtWidgets.QTableWidgetItem(str(sp.get("exe_name") or ""))
                title = str(sp.get("window_title") or "")
                it_title = QtWidgets.QTableWidgetItem(title)
                it_title.setToolTip(title)
                self.table.setItem(row_idx, 0, it_time)
                self.table.setItem(row_idx, 1, it_dur)
                self.table.setItem(row_idx, 2, it_exe)
                self.table.setItem(row_idx, 3, it_title)
        finally:
            self.table.setUpdatesEnabled(True)

    def set_day_data(
        self,
        day: str,
        app_stats: List[Dict[str, Any]],
        spans: List[Dict[str, Any]],
        hourly_minutes: Optional[List[float]] = None,
        active_sec: Optional[int] = None,
    ) -> None:
        self._day = day
        self._spans = (spans or [])[:200]
        if hourly_minutes is not None:
            self.hourly_chart.set_hourly_minutes(day, hourly_minutes)
        else:
            self.hourly_chart.set_spans(day, spans or [])
        if active_sec is not None:
            self.set_today_active_sec(int(active_sec), day=day)
        self.app_bars.set_app_stats(app_stats or [])

        # Defer 200-row table population when StatsView is hidden
        if self.isVisible():
            self._populate_table(self._spans)
            self._pending_table_rows = None
        else:
            self._pending_table_rows = list(self._spans)

    def _on_row_clicked(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._spans) and self._day:
            ts = float(self._spans[row].get("start_ts", 0.0))
            self.jumpToTimestamp.emit(self._day, ts)
