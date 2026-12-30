"""Pure native PySide6 desktop GUI package for PC Activity Audit."""
from __future__ import annotations

import ctypes
import datetime
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import traceback
from typing import Any, Callable, Dict, Optional, Tuple
import weakref

from PySide6 import QtCore, QtGui, QtSvg, QtWidgets
try:
    import shiboken6
except ImportError:
    shiboken6 = None

import config
from db import AuditDB, open_readonly_db
import security_acl

_ACTIVE_WORKERS: set[QtCore.QRunnable] = set()
_ACTIVE_SIGNALS: set[QtCore.QObject] = set()
_WORKER_LOCK = threading.Lock()
_DB_CONN_LOCK = threading.Lock()
_OPEN_RO_CONNS: set[Any] = set()


def escape_like(text: str) -> str:
    """Escape SQLite LIKE wildcards (\\, %, _) for literal substring search with ESCAPE '\\'."""
    return str(text).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def read_meta_value_readonly(key: str, default: str = "", db_path: Optional[Path] = None) -> str:
    """Read a single value from SQLite `meta` via tracked read-only connection (never opens write handle)."""
    target = Path(db_path) if db_path is not None else get_data_paths()["db_path"]
    if not target.is_file():
        return default
    conn = None
    try:
        conn = open_tracked_readonly_db(target)
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row is not None else default
    except Exception:
        return default
    finally:
        close_tracked_readonly_db(conn)


def get_data_paths() -> Dict[str, Any]:
    """Resolve active vault, DB, mirror, and IPC paths dynamically (test-isolation safe)."""
    cfg = config.get_config() if hasattr(config, "get_config") else None

    def _pick_path(attr_name: str, cfg_attr: str, env_name: str = "") -> Path:
        if env_name and os.environ.get(env_name, "").strip():
            return Path(os.environ[env_name].strip())
        if hasattr(config, attr_name):
            return Path(getattr(config, attr_name))
        if cfg is not None and hasattr(cfg, cfg_attr):
            return Path(getattr(cfg, cfg_attr))
        raise RuntimeError(f"Missing config path {attr_name}")

    data_dir = _pick_path("DATA_DIR", "data_dir", "PC_AUDIT_DATA_DIR")
    frames_dir = getattr(config, "FRAMES_DIR", None)
    camera_dir = getattr(config, "CAMERA_DIR", None)
    db_path = getattr(config, "DB_PATH", None)
    log_path = getattr(config, "LOG_PATH", None)
    pid_file = getattr(config, "PID_FILE", None)
    if os.environ.get("PC_AUDIT_DATA_DIR", "").strip() and not hasattr(config, "DATA_DIR"):
        frames_dir = data_dir / "frames"
        camera_dir = data_dir / "camera"
        db_path = data_dir / "audit.db"
        log_path = data_dir / "service.log"
        pid_file = data_dir / "daemon.pid"

    pipe_name = (
        os.environ.get("PC_AUDIT_PIPE_NAME", "").strip()
        or (getattr(cfg, "pipe_name", "") if cfg is not None else "")
        or getattr(config, "PIPE_NAME", r"\\.\pipe\PCActivityAuditControl")
    )
    mutex_name = (
        os.environ.get("PC_AUDIT_MUTEX_NAME", "").strip()
        or (getattr(cfg, "mutex_name", "") if cfg is not None else "")
        or getattr(config, "MUTEX_NAME", r"Local\PCActivityAuditDaemonMutex")
    )
    task_name = (
        os.environ.get("PC_AUDIT_TASK_NAME", "").strip()
        or (config.get_task_name() if hasattr(config, "get_task_name") else "")
        or (getattr(cfg, "task_name", "") if cfg is not None else "")
        or getattr(config, "TASK_NAME", "PCActivityAuditDaemon")
    )

    return {
        "data_dir": data_dir,
        "frames_dir": Path(frames_dir) if frames_dir else data_dir / "frames",
        "camera_dir": Path(camera_dir) if camera_dir else data_dir / "camera",
        "db_path": Path(db_path) if db_path else data_dir / "audit.db",
        "log_path": Path(log_path) if log_path else data_dir / "service.log",
        "pid_file": Path(pid_file) if pid_file else data_dir / "daemon.pid",
        "mirror_log_path": _pick_path("MIRROR_LOG_PATH", "mirror_log_path", "PC_AUDIT_MIRROR_LOG"),
        "pipe_name": pipe_name,
        "mutex_name": mutex_name,
        "task_name": task_name,
        "max_total_gb": float(getattr(config, "MAX_TOTAL_GB", getattr(cfg, "max_total_gb", 20.0))),
        "retention_days": int(getattr(config, "RETENTION_DAYS", getattr(cfg, "retention_days", 7))),
    }


def open_tracked_readonly_db(db_path: Optional[Path] = None):
    """Open a read-only SQLite connection tracked so purge_all can close all readers before VACUUM."""
    target = Path(db_path) if db_path is not None else get_data_paths()["db_path"]
    conn = open_readonly_db(target)
    with _DB_CONN_LOCK:
        _OPEN_RO_CONNS.add(conn)
    return conn


def close_tracked_readonly_db(conn) -> None:
    if conn is None:
        return
    with _DB_CONN_LOCK:
        _OPEN_RO_CONNS.discard(conn)
    try:
        conn.close()
    except Exception:
        pass


def close_all_gui_db_connections() -> None:
    """Close any open tracked read-only connections in the GUI prior to purge_all VACUUM."""
    with _DB_CONN_LOCK:
        conns = list(_OPEN_RO_CONNS)
        _OPEN_RO_CONNS.clear()
    for c in conns:
        try:
            c.close()
        except Exception:
            pass


def pipe_call(payload: Dict[str, Any], timeout: float = 4.0) -> Optional[Dict[str, Any]]:
    """Send a local Named Pipe JSON request to the collector daemon, returning None if offline."""
    try:
        import ipc
    except ImportError:
        return None
    pipe_name = get_data_paths()["pipe_name"]
    try:
        client = ipc.ControlPipeClient(pipe_name=pipe_name, timeout_ms=max(200, int(timeout * 1000)))
        if hasattr(client, "request"):
            return client.request(payload)
        if hasattr(client, "send_command"):
            cmd = str(payload.get("cmd") or "")
            kwargs = {k: v for k, v in payload.items() if k != "cmd"}
            return client.send_command(cmd, **kwargs)
    except Exception:
        return None
    return None


def log_audit_event(
    event_type: str,
    severity: str,
    summary: str,
    detail: str = "",
    category: str = "security",
) -> None:
    """Log a security/audit event via collector Named Pipe, falling back to local AuditDB if offline."""
    resp = pipe_call(
        {
            "cmd": "log_event",
            "category": category,
            "event_type": event_type,
            "severity": severity,
            "summary": summary,
            "detail": detail,
        },
        timeout=2.0,
    )
    if isinstance(resp, dict) and resp.get("ok"):
        return
    try:
        db = AuditDB(get_data_paths()["db_path"])
        try:
            now = datetime.datetime.now().timestamp()
            day = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")
            db.insert_event(now, day, category, event_type, summary, detail, severity)
        finally:
            db.close()
    except Exception:
        pass


class _WorkerSignals(QtCore.QObject):
    finished = QtCore.Signal(object)
    failed = QtCore.Signal(str)


class _FuncRunnable(QtCore.QRunnable):
    def __init__(self, fn: Callable[[], Any]):
        super().__init__()
        self.fn = fn
        self.signals = _WorkerSignals()
        self.setAutoDelete(True)

    @QtCore.Slot()
    def run(self) -> None:
        try:
            res = self.fn()
            self.signals.finished.emit(res)
        except Exception as exc:
            self.signals.failed.emit(f"{exc}\n{traceback.format_exc()}")
        finally:
            with _WORKER_LOCK:
                _ACTIVE_WORKERS.discard(self)


def run_in_worker(
    fn: Callable[[], Any],
    on_success: Optional[Callable[[Any], None]] = None,
    on_error: Optional[Callable[[str], None]] = None,
    parent: Optional[QtCore.QObject] = None,
) -> QtCore.QRunnable:
    """Execute a blocking operation on Qt's global thread pool without freezing the GUI.

    `signals` is anchored in `_ACTIVE_SIGNALS` until queued delivery completes on the
    GUI thread so neither premature GC nor transient widget `deleteLater()` can cause
    `RuntimeError: Internal C++ object (_WorkerSignals) already deleted`.
    """
    task = _FuncRunnable(fn)
    sig = task.signals
    parent_ref = weakref.ref(parent) if parent is not None else None

    def _parent_alive() -> bool:
        if parent_ref is None:
            return True
        obj = parent_ref()
        if obj is None:
            return False
        if shiboken6 is not None:
            return bool(shiboken6.isValid(obj))
        return True

    def _release_sig() -> None:
        with _WORKER_LOCK:
            _ACTIVE_SIGNALS.discard(sig)
        try:
            sig.deleteLater()
        except RuntimeError:
            pass

    def _handle_ok(res: Any) -> None:
        _release_sig()
        if on_success is not None and _parent_alive():
            on_success(res)

    def _handle_err(err_txt: str) -> None:
        _release_sig()
        if on_error is not None and _parent_alive():
            on_error(err_txt)

    sig.finished.connect(_handle_ok, QtCore.Qt.ConnectionType.QueuedConnection)
    sig.failed.connect(_handle_err, QtCore.Qt.ConnectionType.QueuedConnection)

    with _WORKER_LOCK:
        _ACTIVE_WORKERS.add(task)
        _ACTIVE_SIGNALS.add(sig)
    QtCore.QThreadPool.globalInstance().start(task)
    return task


def make_svg_icon(svg_body: str, color: str = "#1D1D1F", size: int = 16, stroke_width: float = 2.0) -> QtGui.QIcon:
    """Render an inline SVG path body onto a crisp high-DPI QIcon using QtSvg."""
    svg_xml = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" '
        f'viewBox="0 0 24 24" fill="none" stroke="{color}" '
        f'stroke-width="{stroke_width}" stroke-linecap="round" stroke-linejoin="round">'
        f"{svg_body}</svg>"
    ).encode("utf-8")
    renderer = QtSvg.QSvgRenderer(QtCore.QByteArray(svg_xml))
    app = QtWidgets.QApplication.instance()
    dpr = app.devicePixelRatio() if app is not None else 1.0
    px_size = max(16, int(round(size * max(1.0, dpr))))
    pm = QtGui.QPixmap(px_size, px_size)
    pm.fill(QtCore.Qt.GlobalColor.transparent)
    painter = QtGui.QPainter(pm)
    renderer.render(painter, QtCore.QRectF(0, 0, px_size, px_size))
    painter.end()
    pm.setDevicePixelRatio(max(1.0, dpr))
    return QtGui.QIcon(pm)


def format_time(ts: float) -> str:
    return datetime.datetime.fromtimestamp(float(ts)).strftime("%H:%M:%S")


def format_datetime(ts: float) -> str:
    return datetime.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")


def format_duration(sec: float) -> str:
    total = max(0, int(round(sec)))
    h = total // 3600
    m = (total % 3600) // 60
    s = total % 60
    if h > 0:
        return f"{h}小时 {m}分"
    if m > 0:
        return f"{m}分 {s}秒"
    return f"{s}秒"


def is_test_or_offscreen() -> bool:
    return (
        os.environ.get("QT_QPA_PLATFORM", "").lower() == "offscreen"
        or "PYTEST_CURRENT_TEST" in os.environ
        or "pytest" in sys.modules
    )


def is_mutex_present(mutex_name: str) -> bool:
    try:
        SYNCHRONIZE = 0x00100000
        handle = ctypes.windll.kernel32.OpenMutexW(SYNCHRONIZE, False, mutex_name)
        if handle:
            ctypes.windll.kernel32.CloseHandle(handle)
            return True
    except Exception:
        pass
    return False


def is_recording_enabled(db_path: Optional[Path] = None) -> bool:
    target = Path(db_path) if db_path is not None else get_data_paths()["db_path"]
    if not target.is_file():
        return True
    conn = None
    try:
        conn = open_tracked_readonly_db(target)
        row = conn.execute("SELECT value FROM meta WHERE key = 'recording_enabled'").fetchone()
        if row is not None:
            return str(row["value"]) != "0"
    except Exception:
        pass
    finally:
        close_tracked_readonly_db(conn)
    return True


def set_recording_enabled(enabled: bool, db_path: Optional[Path] = None) -> None:
    target = Path(db_path) if db_path is not None else get_data_paths()["db_path"]
    db = AuditDB(target)
    try:
        db.set_meta("recording_enabled", "1" if enabled else "0")
    finally:
        db.close()


def is_collector_running() -> bool:
    ping = pipe_call({"cmd": "ping"}, timeout=0.5)
    if isinstance(ping, dict) and ping.get("ok"):
        return True
    return is_mutex_present(get_data_paths()["mutex_name"])


def _collector_target() -> Tuple[Path, Path]:
    """Return (collector_exe_or_py, working_dir) for process launch & scheduled task registration."""
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        return (exe_dir / "PCActivityAuditCollector.exe", exe_dir)
    project_root = Path(__file__).resolve().parent.parent
    return (project_root / "collector.py", project_root)


def start_collector_process() -> bool:
    """Start background collector silently and verify actual readiness (R01)."""
    set_recording_enabled(True)
    if is_test_or_offscreen() or os.environ.get("PC_AUDIT_NO_AUTOSTART", "") == "1":
        return False
    if is_collector_running():
        return True

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    target, cwd = _collector_target()
    if not target.is_file():
        return False
    try:
        if getattr(sys, "frozen", False):
            subprocess.Popen([str(target)], cwd=str(cwd), creationflags=creation_flags, close_fds=True)
        else:
            py_exe = Path(sys.executable)
            pythonw = py_exe.parent / "pythonw.exe"
            runner = pythonw if pythonw.is_file() else py_exe
            subprocess.Popen([str(runner), str(target)], cwd=str(cwd), creationflags=creation_flags, close_fds=True)
    except Exception:
        return False

    # Wait up to 3.5s for actual pipe/mutex readiness rather than blindly reporting Popen success
    deadline = time.monotonic() + 3.5
    while time.monotonic() < deadline:
        if is_collector_running():
            return True
        time.sleep(0.15)
    return is_collector_running()


def stop_collector_process() -> bool:
    """Stop background collector cleanly via Named Pipe shutdown and verify actual exit (R01)."""
    set_recording_enabled(False)
    if is_test_or_offscreen():
        return not is_collector_running()
    resp = pipe_call({"cmd": "shutdown"}, timeout=3.0)
    if isinstance(resp, dict) and resp.get("ok"):
        deadline = time.monotonic() + 3.5
        while time.monotonic() < deadline:
            if not is_collector_running():
                return True
            time.sleep(0.12)
        return not is_collector_running()
    return not is_collector_running()


def get_autostart_state() -> Tuple[Optional[bool], str]:
    """Return (True/False/None, detail) for autostart Scheduled Task."""
    if is_test_or_offscreen():
        return (False, "离屏模式")
    return security_acl.query_autostart_state(get_data_paths()["task_name"])


def get_autostart_enabled() -> bool:
    if is_test_or_offscreen():
        return False
    return security_acl.is_autostart_enabled(get_data_paths()["task_name"])


def set_autostart_enabled(enabled: bool) -> Tuple[bool, str]:
    if is_test_or_offscreen():
        return True, "offscreen-skipped"
    task_name = get_data_paths()["task_name"]
    if not enabled:
        ok = security_acl.disable_autostart_task(task_name)
        return (ok, "已关闭开机自动静默启动" if ok else "关闭开机自启失败")
    target, cwd = _collector_target()
    ok = security_acl.enable_autostart_task(task_name, target, cwd)
    return (ok, "已开启开机自动静默启动" if ok else "开启开机自启失败")
