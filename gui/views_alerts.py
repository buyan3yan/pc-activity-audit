"""View 2: 7-Day Security Alerts & Night Activity Inspector."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from PySide6 import QtCore, QtWidgets

from gui import format_datetime
from gui.theme import get_theme_colors


class AlertsView(QtWidgets.QWidget):
    jumpToTimestamp = QtCore.Signal(str, float)  # (day, ts)

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self._colors: Dict[str, str] = get_theme_colors("light")
        self._alerts: List[Dict[str, Any]] = []
        self._nights: List[Dict[str, Any]] = []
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

        h1 = QtWidgets.QLabel("7 天安全异常概览")
        h1.setObjectName("TitleH1")
        cl.addWidget(h1)

        # 4 KPI Cards
        kpi_row = QtWidgets.QHBoxLayout()
        kpi_row.setSpacing(14)
        self.lbl_unlock = self._make_kpi(kpi_row, "解锁与唤醒", None)
        self.lbl_usb = self._make_kpi(kpi_row, "外接存储与移动设备", "red")
        self.lbl_file = self._make_kpi(kpi_row, "文件复制与变更", "orange")
        self.lbl_night = self._make_kpi(kpi_row, "夜间活动 (00:00–07:00)", "purple")
        cl.addLayout(kpi_row)

        # Split 2 Columns
        split = QtWidgets.QHBoxLayout()
        split.setSpacing(16)

        # Left: Alerts Feed
        left_card = QtWidgets.QFrame()
        left_card.setObjectName("AppleCard")
        ll = QtWidgets.QVBoxLayout(left_card)
        ll.setContentsMargins(18, 16, 18, 16)
        ll.setSpacing(10)
        lh = QtWidgets.QHBoxLayout()
        lt = QtWidgets.QLabel("关键安全事件")
        lt.setObjectName("CardTitle")
        ls = QtWidgets.QLabel("点击定位至对应时刻")
        ls.setObjectName("MutedLabel")
        lh.addWidget(lt)
        lh.addStretch(1)
        lh.addWidget(ls)
        ll.addLayout(lh)

        self.alerts_list = QtWidgets.QListWidget()
        self.alerts_list.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        self.alerts_list.setMinimumHeight(420)
        self.alerts_list.setVerticalScrollMode(QtWidgets.QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.alerts_list.itemClicked.connect(self._on_item_clicked)
        ll.addWidget(self.alerts_list, 1)

        # Right: Night Frames Feed
        right_card = QtWidgets.QFrame()
        right_card.setObjectName("AppleCard")
        rl = QtWidgets.QVBoxLayout(right_card)
        rl.setContentsMargins(18, 16, 18, 16)
        rl.setSpacing(10)
        rh = QtWidgets.QHBoxLayout()
        rt = QtWidgets.QLabel("夜间时段记录")
        rt.setObjectName("CardTitle")
        rs = QtWidgets.QLabel("00:00 – 06:59")
        rs.setObjectName("MutedLabel")
        rh.addWidget(rt)
        rh.addStretch(1)
        rh.addWidget(rs)
        rl.addLayout(rh)

        self.night_list = QtWidgets.QListWidget()
        self.night_list.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        self.night_list.setMinimumHeight(420)
        self.night_list.setVerticalScrollMode(QtWidgets.QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.night_list.itemClicked.connect(self._on_item_clicked)
        rl.addWidget(self.night_list, 1)

        split.addWidget(left_card, 12)
        split.addWidget(right_card, 10)
        cl.addLayout(split, 1)

        scroll.setWidget(content)
        outer.addWidget(scroll)

    def _make_kpi(self, parent_lay: QtWidgets.QHBoxLayout, title: str, color_key: Optional[str]) -> QtWidgets.QLabel:
        card = QtWidgets.QFrame()
        card.setObjectName("AppleCard")
        vl = QtWidgets.QVBoxLayout(card)
        vl.setContentsMargins(18, 14, 18, 14)
        vl.setSpacing(6)
        lbl_t = QtWidgets.QLabel(title)
        lbl_t.setObjectName("MutedLabel")
        lbl_v = QtWidgets.QLabel("0")
        lbl_v.setObjectName("KpiValue")
        lbl_v.setProperty("color_key", color_key or "")
        vl.addWidget(lbl_t)
        vl.addWidget(lbl_v)
        parent_lay.addWidget(card, 1)
        return lbl_v

    def set_theme_colors(self, colors: Dict[str, str]) -> None:
        self._colors = colors
        for lbl in (self.lbl_unlock, self.lbl_usb, self.lbl_file, self.lbl_night):
            ck = lbl.property("color_key")
            if ck and ck in colors:
                lbl.setStyleSheet(f"color: {colors[ck]};")
            else:
                lbl.setStyleSheet("")
        self._render_lists()

    def set_data(self, alerts: List[Dict[str, Any]], night_frames: List[Dict[str, Any]]) -> None:
        self._alerts = alerts or []
        self._nights = night_frames or []

        unlock_cnt = sum(
            1
            for a in self._alerts
            if a.get("event_type") in ("SCREEN_UNLOCK", "SLEEP_RESUME", "SEC_UNLOCK", "UAC_OR_SHORT_UNLOCK", "SEC_LOGON_FAIL")
        )
        usb_cnt = sum(1 for a in self._alerts if a.get("category") == "usb")
        file_cnt = sum(1 for a in self._alerts if a.get("event_type") in ("FILE_COPIED", "FILE_DELETED", "FILE_MOVED"))

        self.lbl_unlock.setText(str(unlock_cnt))
        self.lbl_usb.setText(str(usb_cnt))
        self.lbl_file.setText(str(file_cnt))
        self.lbl_night.setText(str(len(self._nights)))
        self._render_lists()

    def _render_lists(self) -> None:
        self.alerts_list.clear()
        if not self._alerts:
            it = QtWidgets.QListWidgetItem("近 7 天暂无安全异常记录")
            it.setFlags(QtCore.Qt.ItemFlag.NoItemFlags)
            it.setTextAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
            self.alerts_list.addItem(it)
        else:
            for e in self._alerts:
                self._add_feed_row(
                    self.alerts_list,
                    str(e.get("day") or ""),
                    float(e.get("ts", 0.0)),
                    str(e.get("event_type") or ""),
                    str(e.get("summary") or ""),
                    str(e.get("detail") or ""),
                    str(e.get("severity") or "warn"),
                )

        self.night_list.clear()
        if not self._nights:
            it = QtWidgets.QListWidgetItem("近 7 天夜间（00:00 – 06:59）无屏幕活动")
            it.setFlags(QtCore.Qt.ItemFlag.NoItemFlags)
            it.setTextAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
            self.night_list.addItem(it)
        else:
            for f in self._nights:
                self._add_feed_row(
                    self.night_list,
                    str(f.get("day") or ""),
                    float(f.get("ts", 0.0)),
                    str(f.get("exe_name") or "桌面"),
                    str(f.get("window_title") or "(无标题)"),
                    "",
                    "warn",
                )

    def _add_feed_row(
        self,
        lst: QtWidgets.QListWidget,
        day: str,
        ts: float,
        tag: str,
        summary: str,
        detail: str,
        severity: str,
    ) -> None:
        item = QtWidgets.QListWidgetItem()
        item.setData(QtCore.Qt.ItemDataRole.UserRole, (day, ts))

        w = QtWidgets.QWidget()
        hl = QtWidgets.QHBoxLayout(w)
        hl.setContentsMargins(6, 7, 6, 7)
        hl.setSpacing(8)

        dot_col = self._colors["red"] if severity == "alert" else self._colors["orange"]
        dot = QtWidgets.QLabel()
        dot.setFixedSize(7, 7)
        dot.setStyleSheet(f"background-color: {dot_col}; border-radius: 3.5px;")
        dw = QtWidgets.QVBoxLayout()
        dw.setContentsMargins(0, 5, 0, 0)
        dw.addWidget(dot)
        dw.addStretch(1)
        hl.addLayout(dw)

        vl = QtWidgets.QVBoxLayout()
        vl.setContentsMargins(0, 0, 0, 0)
        vl.setSpacing(2)
        top = QtWidgets.QHBoxLayout()
        ts_lbl = QtWidgets.QLabel(format_datetime(ts))
        ts_lbl.setStyleSheet(f"color: {self._colors['text_3']}; font-family: 'Cascadia Mono', 'Consolas', monospace; font-size: 11px;")
        tag_lbl = QtWidgets.QLabel(tag)
        tag_lbl.setStyleSheet(f"color: {self._colors['text_3']}; font-size: 11px;")
        top.addWidget(ts_lbl)
        top.addStretch(1)
        top.addWidget(tag_lbl)
        vl.addLayout(top)

        sum_lbl = QtWidgets.QLabel(summary)
        sum_lbl.setWordWrap(True)
        sum_lbl.setStyleSheet(f"color: {self._colors['text']}; font-size: 12.5px; font-weight: 500;")
        vl.addWidget(sum_lbl)
        if detail:
            det_lbl = QtWidgets.QLabel(detail[:140] + ("..." if len(detail) > 140 else ""))
            det_lbl.setWordWrap(True)
            det_lbl.setStyleSheet(f"color: {self._colors['text_3']}; font-size: 11px;")
            vl.addWidget(det_lbl)

        hl.addLayout(vl, 1)
        item.setSizeHint(w.sizeHint())
        lst.addItem(item)
        lst.setItemWidget(item, w)

    def _on_item_clicked(self, item: QtWidgets.QListWidgetItem) -> None:
        payload = item.data(QtCore.Qt.ItemDataRole.UserRole)
        if payload and isinstance(payload, tuple):
            day, ts = payload
            self.jumpToTimestamp.emit(str(day), float(ts))
