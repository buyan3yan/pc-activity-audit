# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for PC Activity Audit (--onedir, shared _internal/, zero-PII co_filename)."""

import os
from pathlib import Path
import types

from PyInstaller.config import CONF

_STAGE_SRC = Path(os.environ.get("PCA_STAGE_SRC", SPECPATH)).resolve()

_COMMON_EXCLUDES = [
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebEngineQuick",
    "PySide6.QtWebChannel",
    "PySide6.QtWebSockets",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "http.server",
    "web_server",
    "static",
    "tkinter",
    "unittest",
    "pytest",
]

_COLLECTOR_EXCLUDES = _COMMON_EXCLUDES + [
    "PySide6",
    "shiboken6",
    "gui",
    "gui_app",
]

_GUI_HIDDENIMPORTS = [
    "PySide6.QtCore",
    "PySide6.QtGui",
    "PySide6.QtWidgets",
    "PySide6.QtSvg",
    "win32crypt",
    "win32api",
    "win32con",
    "win32event",
    "win32file",
    "win32pipe",
    "win32security",
    "ntsecuritycon",
    "pywintypes",
]

_COLLECTOR_HIDDENIMPORTS = [
    "win32crypt",
    "win32api",
    "win32con",
    "win32event",
    "win32file",
    "win32pipe",
    "win32security",
    "win32gui",
    "win32process",
    "win32clipboard",
    "win32com",
    "win32com.client",
    "pythoncom",
    "ntsecuritycon",
    "pywintypes",
    "watchdog.observers.read_directory_changes",
]


def _normalize_filename(orig: str, mod_name: str) -> str:
    """Strip any local user/build absolute directory prefix from code object filenames."""
    if not orig:
        return f"<frozen {mod_name}>"
    norm = orig.replace("\\", "/")
    low = norm.lower()
    for marker in ("/site-packages/", "/lib/", "/src/"):
        idx = low.find(marker)
        if idx >= 0:
            rel = norm[idx + 1 :]
            return rel
    if ":" in norm or norm.startswith("/"):
        return mod_name.replace(".", "/") + ".py"
    return norm


def _scrub_code_obj(code_obj: types.CodeType, mod_name: str) -> types.CodeType:
    new_filename = _normalize_filename(code_obj.co_filename, mod_name)
    new_consts = []
    consts_changed = False
    for c in code_obj.co_consts:
        if isinstance(c, types.CodeType):
            sc = _scrub_code_obj(c, mod_name)
            if sc is not c:
                consts_changed = True
            new_consts.append(sc)
        else:
            new_consts.append(c)
    if new_filename != code_obj.co_filename or consts_changed:
        return code_obj.replace(
            co_filename=new_filename,
            co_consts=tuple(new_consts) if consts_changed else code_obj.co_consts,
        )
    return code_obj


def _scrub_analysis_code_cache(analysis) -> None:
    """Normalize co_filename across all PYZ code objects before PYZ serialization."""
    from PyInstaller.building.utils import get_code_object

    code_cache = CONF["code_cache"].setdefault(id(analysis.pure), {})
    for name, src_path, typecode in analysis.pure:
        if src_path in {"-", None}:
            continue
        if name not in code_cache:
            optim_level = {"PYMODULE": 0, "PYMODULE-1": 1, "PYMODULE-2": 2}.get(typecode, 0)
            try:
                code_cache[name] = get_code_object(name, src_path, optimize=optim_level)
            except SyntaxError:
                continue
        co = code_cache.get(name)
        if isinstance(co, types.CodeType):
            code_cache[name] = _scrub_code_obj(co, name)


a_gui = Analysis(
    [str(_STAGE_SRC / "gui_app.py")],
    pathex=[str(_STAGE_SRC)],
    binaries=[],
    datas=[],
    hiddenimports=_GUI_HIDDENIMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=_COMMON_EXCLUDES,
    noarchive=False,
    optimize=0,
)

a_collector = Analysis(
    [str(_STAGE_SRC / "collector.py")],
    pathex=[str(_STAGE_SRC)],
    binaries=[],
    datas=[],
    hiddenimports=_COLLECTOR_HIDDENIMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=_COLLECTOR_EXCLUDES,
    noarchive=False,
    optimize=0,
)

_scrub_analysis_code_cache(a_gui)
_scrub_analysis_code_cache(a_collector)

pyz_gui = PYZ(a_gui.pure)
pyz_collector = PYZ(a_collector.pure)

exe_gui = EXE(
    pyz_gui,
    a_gui.scripts,
    [],
    exclude_binaries=True,
    name="PCActivityAudit",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

exe_collector = EXE(
    pyz_collector,
    a_collector.scripts,
    [],
    exclude_binaries=True,
    name="PCActivityAuditCollector",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe_gui,
    a_gui.binaries,
    a_gui.datas,
    exe_collector,
    a_collector.binaries,
    a_collector.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="PCActivityAudit",
)
