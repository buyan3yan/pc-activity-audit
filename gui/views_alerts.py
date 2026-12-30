"""View 2: 7-Day Security Alerts & Night Activity Inspector (QListView delegate + R13/R15 fixed)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from PySide6 import QtCore, QtWidgets

from gui.event_model import EventFeedDelegate, EventFeedModel, ROLE_JUMP_PAYLOAD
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

        # 5 Factual KPI Cards (R13: separates SEC_LOGON_FAIL from real unlocks & wakes!)
        kpi_row = QtWidgets.QHBoxLayout()
        kpi_row.setSpacing(12)
        self.lbl_unlock = self._make_kpi(kpi_row, "解锁与唤醒", None)
        self.lbl_fail = self._make_kpi(kpi_row, "登录验证失败", "red")
        self.lbl_usb = self._make_kpi(kpi_row, "外接存储与设备接入", "red")
        self.lbl_file = self._make_kpi(kpi_row, "文件变更与剪贴板", "orange")
        self.lbl_night = self._make_kpi(kpi_row, "夜间屏幕记录 (00–07时)", "purple")
        cl.addLayout(kpi_row)

        split = QtWidgets.QHBoxLayout()
        split.setSpacing(16)

        # Left: Alerts Feed (QListView + Model + Delegate — zero per-row QWidgets)
        left_card = QtWidgets.QFrame()
        left_card.setObjectName("AppleCard")
        ll = QtWidgets.QVBoxLayout(left_card)
        ll.setContentsMargins(18, 16, 18, 16)
        ll.setSpacing(10)
        lh = QtWidgets.QHBoxLayout()
        lt = QtWidgets.QLabel("关键安全事件")
        lt.setObjectName("CardTitle")
        self.lbl_alerts_sub = QtWidgets.QLabel("点击定位至对应时刻")
        self.lbl_alerts_sub.setObjectName("MutedLabel")
        lh.addWidget(lt)
        lh.addStretch(1)
        lh.addWidget(self.lbl_alerts_sub)
        ll.addLayout(lh)

        self.alerts_model = EventFeedModel(show_date=True, parent=self)
        self.alerts_delegate = EventFeedDelegate(show_date=True, parent=self)
        self.alerts_list = QtWidgets.QListView()
        self.alerts_list.setModel(self.alerts_model)
        self.alerts_list.setItemDelegate(self.alerts_delegate)
        self.alerts_list.setUniformItemSizes(True)
        self.alerts_list.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        self.alerts_list.setMinimumHeight(420)
        self.alerts_list.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.alerts_list.setVerticalScrollMode(QtWidgets.QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.alerts_list.setMouseTracking(True)
        self.alerts_list.clicked.connect(self._on_index_clicked)
        ll.addWidget(self.alerts_list, 1)

        self.lbl_alerts_empty = QtWidgets.QLabel("近 7 天暂无安全异常记录")
        self.lbl_alerts_empty.setObjectName("MutedLabel")
        self.lbl_alerts_empty.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.lbl_alerts_empty.hide()
        ll.addWidget(self.lbl_alerts_empty)

        # Right: Night Frames Feed
        right_card = QtWidgets.QFrame()
        right_card.setObjectName("AppleCard")
        rl = QtWidgets.QVBoxLayout(right_card)
        rl.setContentsMargins(18, 16, 18, 16)
        rl.setSpacing(10)
        rh = QtWidgets.QHBoxLayout()
        rt = QtWidgets.QLabel("夜间时段记录")
        rt.setObjectName("CardTitle")
        self.lbl_night_sub = QtWidgets.QLabel("00:00 – 06:59")
        self.lbl_night_sub.setObjectName("MutedLabel")
        rh.addWidget(rt)
        rh.addStretch(1)
        rh.addWidget(self.lbl_night_sub)
        rl.addLayout(rh)

        self.night_model = EventFeedModel(show_date=True, parent=self)
        self.night_delegate = EventFeedDelegate(show_date=True, parent=self)
        self.night_list = QtWidgets.QListView()
        self.night_list.setModel(self.night_model)
        self.night_list.setItemDelegate(self.night_delegate)
        self.night_list.setUniformItemSizes(True)
        self.night_list.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        self.night_list.setMinimumHeight(420)
        self.night_list.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.night_list.setVerticalScrollMode(QtWidgets.QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.night_list.setMouseTracking(True)
        self.night_list.clicked.connect(self._on_index_clicked)
        rl.addWidget(self.night_list, 1)

        self.lbl_night_empty = QtWidgets.QLabel("近 7 天夜间（00:00 – 06:59）无屏幕活动")
        self.lbl_night_empty.setObjectName("MutedLabel")
        self.lbl_night_empty.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.lbl_night_empty.hide()
        rl.addWidget(self.lbl_night_empty)

        split.addWidget(left_card, 12)
        split.addWidget(right_card, 10)
        cl.addLayout(split, 1)

        scroll.setWidget(content)
        outer.addWidget(scroll)

    def _make_kpi(self, parent_lay: QtWidgets.QHBoxLayout, title: str, color_key: Optional[str]) -> QtWidgets.QLabel:
        card = QtWidgets.QFrame()
        card.setObjectName("AppleCard")
        vl = QtWidgets.QVBoxLayout(card)
        vl.setContentsMargins(16, 14, 16, 14)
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
        for lbl in (self.lbl_unlock, self.lbl_fail, self.lbl_usb, self.lbl_file, self.lbl_night):
            ck = lbl.property("color_key")
            if ck and ck in colors:
                lbl.setStyleSheet(f"color: {colors[ck]};")
            else:
                lbl.setStyleSheet("")
        self.alerts_delegate.set_theme_colors(colors)
        self.night_delegate.set_theme_colors(colors)
        self.alerts_list.viewport().update()
        self.night_list.viewport().update()

    def clear_data(self) -> None:
        self._alerts = []
        self._nights = []
        self.alerts_model.clear()
        self.night_model.clear()
        for lbl in (self.lbl_unlock, self.lbl_fail, self.lbl_usb, self.lbl_file, self.lbl_night):
            lbl.setText("0")

    def set_data(
        self,
        alerts: List[Dict[str, Any]],
        night_frames: List[Dict[str, Any]],
        totals: Optional[Dict[str, int]] = None,
    ) -> None:
        self._alerts = alerts or []
        self._nights = night_frames or []

        if totals is not None:
            # R15: full SQL counts independent of list LIMIT
            unlock_cnt = int(totals.get("unlock", 0))
            fail_cnt = int(totals.get("logon_fail", 0))
            usb_cnt = int(totals.get("usb", 0))
            file_cnt = int(totals.get("file", 0))
            night_cnt = int(totals.get("night", len(self._nights)))
        else:
            # R13: strict separation — SEC_LOGON_FAIL & short secure-desktop flashes are NOT counted as unlocks
            unlock_cnt = sum(
                1 for a in self._alerts if a.get("event_type") in ("SCREEN_UNLOCK", "SLEEP_RESUME", "SEC_UNLOCK")
            )
            fail_cnt = sum(1 for a in self._alerts if a.get("event_type") == "SEC_LOGON_FAIL")
            usb_cnt = sum(1 for a in self._alerts if a.get("event_type") in ("USB_MOUNT", "USB_DEVICE_PLUG"))
            file_cnt = sum(1 for a in self._alerts if a.get("event_type") in ("FILE_COPIED", "FILE_DELETED", "FILE_MOVED"))
            night_cnt = len(self._nights)

        self.lbl_unlock.setText(str(unlock_cnt))
        self.lbl_fail.setText(str(fail_cnt))
        self.lbl_usb.setText(str(usb_cnt))
        self.lbl_file.setText(str(file_cnt))
        self.lbl_night.setText(str(night_cnt))

        self.alerts_model.set_rows(self._alerts)
        if not self._alerts:
            self.alerts_list.hide()
            self.lbl_alerts_empty.show()
        else:
            self.lbl_alerts_empty.hide()
            self.alerts_list.show()

        night_rows = [
            {
                "day": str(f.get("day") or ""),
                "ts": float(f.get("ts", 0.0)),
                "event_type": str(f.get("exe_name") or "桌面"),
                "summary": str(f.get("window_title") or "(无标题)"),
                "detail": "",
                "severity": "warn",
            }
            for f in self._nights
        ]
        self.night_model.set_rows(night_rows)
        if not night_rows:
            self.night_list.hide()
            self.lbl_night_empty.show()
        else:
            self.lbl_night_empty.hide()
            self.night_list.show()

    def _on_index_clicked(self, index: QtCore.QModelIndex) -> None:
        payload = index.data(ROLE_JUMP_PAYLOAD)
        if payload and isinstance(payload, tuple):
            day, ts = payload
            self.jumpToTimestamp.emit(str(day), float(ts))
