"""Pure Native PySide6 Desktop GUI entrypoint for PC Activity Audit."""
from __future__ import annotations

import ctypes
from pathlib import Path
import sys
from typing import Optional

from PySide6 import QtCore, QtWidgets

from db import AuditDB
from gui import get_data_paths
from gui.main_window import MainWindow


def create_main_window() -> MainWindow:
    """Create and return the native MainWindow (used by main() and automated tests)."""
    paths = get_data_paths()
    paths["data_dir"].mkdir(parents=True, exist_ok=True)
    if not paths["db_path"].is_file():
        db = AuditDB(paths["db_path"])
        db.close()
    return MainWindow()


def main(argv: Optional[list[str]] = None) -> int:
    try:
        ctypes.windll.user32.SetProcessDpiAwarenessContext(-4)
    except Exception:
        pass

    app = QtWidgets.QApplication.instance()
    if app is None:
        app = QtWidgets.QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("PC Activity Audit")
    app.setOrganizationName("PCActivityAudit")

    win = create_main_window()
    win.show()
    return int(app.exec())


if __name__ == "__main__":
    raise SystemExit(main())
