"""Apple macOS Sequoia Light/Dark theme, QSS stylesheet builder, DB meta persistence & Win32 titlebar sync."""
from __future__ import annotations

import ctypes
from ctypes import byref, c_int, sizeof
from pathlib import Path
from typing import Dict

from PySide6 import QtCore, QtGui, QtWidgets

from db import AuditDB
from gui import close_tracked_readonly_db, open_tracked_readonly_db

LIGHT_COLORS: Dict[str, str] = {
    "name": "light",
    "bg": "#F5F5F7",
    "canvas": "#FFFFFF",
    "sidebar": "#EFEFF2",
    "surface": "#FFFFFF",
    "surface_2": "#F5F5F7",
    "surface_3": "#E8E8ED",
    "seg_bg": "#E5E5EA",
    "seg_active": "#FFFFFF",
    "line": "#E5E5EA",
    "line_strong": "#D1D1D6",
    "text": "#1D1D1F",
    "text_2": "#6E6E73",
    "text_3": "#86868B",
    "blue": "#0071E3",
    "blue_hover": "#0077ED",
    "blue_soft": "rgba(0, 113, 227, 0.12)",
    "green": "#28CD41",
    "orange": "#FF9500",
    "red": "#FF3B30",
    "purple": "#AF52DE",
    "tl_bg": "#F5F5F7",
    "tl_bar": "rgba(0, 113, 227, 0.40)",
    "tl_empty": "rgba(0, 0, 0, 0.06)",
    "vp_bg": "#111113",
}

DARK_COLORS: Dict[str, str] = {
    "name": "dark",
    "bg": "#141416",
    "canvas": "#141416",
    "sidebar": "#1B1B1E",
    "surface": "#1C1C1E",
    "surface_2": "#2C2C2E",
    "surface_3": "#3A3A3C",
    "seg_bg": "#2C2C2E",
    "seg_active": "#3A3A3C",
    "line": "#2C2C2E",
    "line_strong": "#3E3E42",
    "text": "#F5F5F7",
    "text_2": "#A1A1A6",
    "text_3": "#86868B",
    "blue": "#0A84FF",
    "blue_hover": "#409CFF",
    "blue_soft": "rgba(10, 132, 255, 0.20)",
    "green": "#30D158",
    "orange": "#FF9F0A",
    "red": "#FF453A",
    "purple": "#BF5AF2",
    "tl_bg": "#141416",
    "tl_bar": "rgba(10, 132, 255, 0.48)",
    "tl_empty": "rgba(255, 255, 255, 0.08)",
    "vp_bg": "#08080A",
}

DWMWA_USE_IMMUTABLE_DARK_MODE = 20
DWMWA_USE_IMMUTABLE_DARK_MODE_OLD = 19


def get_theme_colors(theme_name: str) -> Dict[str, str]:
    return DARK_COLORS if theme_name == "dark" else LIGHT_COLORS


def apply_win32_titlebar_theme(widget: QtWidgets.QWidget, dark: bool) -> None:
    """Sync Win32 DWM titlebar dark/light attribute, failing safe on offscreen or unsupported builds."""
    try:
        plat = (QtGui.QGuiApplication.platformName() or "").lower()
        if plat == "offscreen" or "windows" not in plat:
            return
        if widget is None or not widget.testAttribute(QtCore.Qt.WidgetAttribute.WA_WState_Created):
            return
        hwnd = int(widget.winId())
        if not hwnd:
            return
        dwmapi = getattr(ctypes.windll, "dwmapi", None)
        if dwmapi is None:
            return
        val = c_int(1 if dark else 0)
        hr = dwmapi.DwmSetWindowAttribute(
            hwnd, DWMWA_USE_IMMUTABLE_DARK_MODE, byref(val), sizeof(val)
        )
        if hr != 0:
            dwmapi.DwmSetWindowAttribute(
                hwnd, DWMWA_USE_IMMUTABLE_DARK_MODE_OLD, byref(val), sizeof(val)
            )
    except Exception:
        pass


def load_theme_from_db(db_path: Path) -> str:
    if not Path(db_path).is_file():
        return "light"
    conn = None
    try:
        conn = open_tracked_readonly_db(db_path)
        row = conn.execute("SELECT value FROM meta WHERE key = 'ui_theme'").fetchone()
        if row and row["value"] in ("light", "dark"):
            return str(row["value"])
    except Exception:
        pass
    finally:
        close_tracked_readonly_db(conn)
    return "light"


def save_theme_to_db(db_path: Path, theme: str) -> None:
    norm = "dark" if theme == "dark" else "light"
    db = AuditDB(db_path)
    try:
        db.set_meta("ui_theme", norm)
    finally:
        db.close()


def load_seen_ts_from_db(db_path: Path, key: str) -> float:
    if not Path(db_path).is_file():
        return 0.0
    conn = None
    try:
        conn = open_tracked_readonly_db(db_path)
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        if row and row["value"]:
            return float(row["value"])
    except Exception:
        pass
    finally:
        close_tracked_readonly_db(conn)
    return 0.0


def save_seen_ts_to_db(db_path: Path, key: str, ts: float) -> None:
    try:
        db = AuditDB(db_path)
        try:
            db.set_meta(key, str(float(ts)))
        finally:
            db.close()
    except Exception:
        pass


def build_stylesheet(theme_name: str) -> str:
    c = get_theme_colors(theme_name)
    return f"""
    QWidget {{
        font-family: "Segoe UI Variable Text", "Microsoft YaHei UI", "PingFang SC", "Segoe UI", sans-serif;
        color: {c['text']};
        font-size: 13px;
    }}
    QMainWindow, QDialog {{
        background-color: {c['bg']};
    }}
    QWidget#AppRoot, QWidget#StageWrap, QScrollArea, QWidget#ScrollContent {{
        background-color: {c['bg']};
        border: none;
    }}
    QFrame#Sidebar {{
        background-color: {c['sidebar']};
        border-right: 1px solid {c['line']};
    }}
    QFrame#Topbar {{
        background-color: {c['surface']};
        border-bottom: 1px solid {c['line']};
    }}
    QFrame#Inspector {{
        background-color: {c['surface']};
        border-left: 1px solid {c['line']};
    }}
    QFrame#AppleCard, QFrame#StorageCard, QFrame#ScrubberCard, QFrame#PhotoCard, QFrame#SettingsCard {{
        background-color: {c['surface']};
        border: 1px solid {c['line']};
        border-radius: 14px;
    }}
    QFrame#AuthCard {{
        background-color: {c['surface']};
        border: 1px solid {c['line_strong']};
        border-radius: 22px;
    }}
    QFrame#ViewportBox {{
        background-color: {c['vp_bg']};
        border-radius: 16px;
        border: 1px solid {c['line']};
    }}
    QFrame#InfoBanner {{
        background-color: {c['blue_soft']};
        border-radius: 12px;
        border: none;
    }}
    QFrame#SegBox {{
        background-color: {c['seg_bg']};
        border-radius: 14px;
        padding: 2px;
    }}
    QFrame#DatePill {{
        background-color: {c['seg_bg']};
        border-radius: 15px;
    }}
    QLabel#TitleH1 {{
        font-size: 21px;
        font-weight: 700;
        color: {c['text']};
    }}
    QLabel#CardTitle {{
        font-size: 14px;
        font-weight: 600;
        color: {c['text']};
    }}
    QLabel#SectionLabel {{
        font-size: 11px;
        font-weight: 600;
        color: {c['text_3']};
    }}
    QLabel#MutedLabel {{
        font-size: 12px;
        color: {c['text_2']};
    }}
    QLabel#MonoLabel {{
        font-family: "Cascadia Mono", "Consolas", monospace;
        color: {c['text_2']};
    }}
    QLabel#KpiValue {{
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 26px;
        font-weight: 700;
        color: {c['text']};
    }}
    QLabel#ErrorLabel {{
        color: {c['red']};
        font-size: 12px;
        font-weight: 500;
    }}
    QLabel#SuccessLabel {{
        color: {c['green']};
        font-size: 12px;
        font-weight: 500;
    }}
    QPushButton#NavButton {{
        text-align: left;
        padding: 9px 12px;
        border-radius: 10px;
        border: none;
        background-color: transparent;
        color: {c['text_2']};
        font-size: 13.5px;
        font-weight: 500;
    }}
    QPushButton#NavButton:hover {{
        background-color: {c['seg_bg']};
        color: {c['text']};
    }}
    QPushButton#NavButton[active="true"] {{
        background-color: {c['blue']};
        color: #FFFFFF;
    }}
    QPushButton#PillButton {{
        background-color: {c['surface']};
        border: 1px solid {c['line_strong']};
        border-radius: 15px;
        padding: 5px 14px;
        color: {c['text']};
        font-weight: 500;
    }}
    QPushButton#PillButton:hover {{
        background-color: {c['surface_2']};
    }}
    QPushButton#PrimaryButton {{
        background-color: {c['blue']};
        border: 1px solid {c['blue']};
        border-radius: 15px;
        padding: 6px 15px;
        color: #FFFFFF;
        font-weight: 600;
    }}
    QPushButton#PrimaryButton:hover {{
        background-color: {c['blue_hover']};
    }}
    QPushButton#PrimaryButton:disabled {{
        opacity: 0.55;
    }}
    QPushButton#SoftDangerButton {{
        background-color: rgba(255, 59, 48, 0.12);
        border: 1px solid rgba(255, 59, 48, 0.28);
        border-radius: 14px;
        padding: 5px 12px;
        color: {c['red']};
        font-weight: 500;
    }}
    QPushButton#SoftDangerButton:hover {{
        background-color: rgba(255, 59, 48, 0.20);
    }}
    QPushButton#LinkButton {{
        background: transparent;
        border: none;
        color: {c['blue']};
        font-weight: 500;
        padding: 3px 6px;
    }}
    QPushButton#LinkButton:hover {{
        text-decoration: underline;
    }}
    QPushButton#SegButton {{
        background: transparent;
        border: none;
        border-radius: 11px;
        padding: 4px 10px;
        color: {c['text_2']};
        font-size: 12px;
        font-weight: 500;
    }}
    QPushButton#SegButton[active="true"] {{
        background-color: {c['seg_active']};
        color: {c['text']};
    }}
    QPushButton#ChipButton {{
        background-color: {c['surface_2']};
        border: 1px solid {c['line_strong']};
        border-radius: 12px;
        padding: 3px 9px;
        color: {c['text_2']};
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 11.5px;
    }}
    QPushButton#ChipButton:hover {{
        border-color: {c['blue']};
        color: {c['text']};
    }}
    QPushButton#ChipButton[active="true"] {{
        background-color: {c['blue']};
        border-color: {c['blue']};
        color: #FFFFFF;
    }}
    QPushButton#SpotlightButton {{
        background-color: {c['seg_bg']};
        border: 1px solid transparent;
        border-radius: 16px;
        padding: 6px 14px;
        text-align: left;
        color: {c['text_3']};
    }}
    QPushButton#SpotlightButton:hover {{
        background-color: {c['surface_2']};
        border-color: {c['line_strong']};
        color: {c['text_2']};
    }}
    QLineEdit, QDoubleSpinBox, QSpinBox, QComboBox {{
        background-color: {c['surface_2']};
        border: 1px solid {c['line_strong']};
        border-radius: 10px;
        padding: 7px 11px;
        color: {c['text']};
        selection-background-color: {c['blue']};
    }}
    QLineEdit:focus, QDoubleSpinBox:focus, QSpinBox:focus, QComboBox:focus {{
        border: 1.5px solid {c['blue']};
        background-color: {c['surface']};
    }}
    QLineEdit#PinBox {{
        background-color: {c['surface']};
        border: 1.5px solid {c['line_strong']};
        border-radius: 14px;
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 22px;
        font-weight: 700;
        padding: 0px;
    }}
    QLineEdit#PinBox:focus {{
        border: 2px solid {c['blue']};
    }}
    QComboBox#DateCombo {{
        background-color: {c['seg_active']};
        border: none;
        border-radius: 12px;
        padding: 3px 12px;
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 12.5px;
        font-weight: 600;
    }}
    QTableWidget {{
        background-color: {c['surface']};
        border: none;
        gridline-color: {c['line']};
        color: {c['text_2']};
        alternate-background-color: {c['surface_2']};
    }}
    QTableWidget::item:selected {{
        background-color: {c['blue_soft']};
        color: {c['text']};
    }}
    QHeaderView::section {{
        background-color: {c['surface']};
        color: {c['text_3']};
        border: none;
        border-bottom: 1px solid {c['line']};
        padding: 7px 8px;
        font-size: 11.5px;
        font-weight: 600;
    }}
    QProgressBar {{
        background-color: {c['seg_bg']};
        border: none;
        border-radius: 3px;
        height: 6px;
        text-align: center;
    }}
    QProgressBar::chunk {{
        background-color: {c['blue']};
        border-radius: 3px;
    }}
    QScrollBar:vertical {{
        background: transparent;
        width: 7px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical {{
        background: rgba(134, 134, 139, 0.35);
        border-radius: 3px;
        min-height: 24px;
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    QToolTip {{
        background-color: {c['surface']};
        color: {c['text']};
        border: 1px solid {c['line_strong']};
        border-radius: 8px;
        padding: 5px 9px;
    }}
    """
