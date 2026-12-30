"""Dynamic runtime configuration for PC Activity Audit (local-only, 7-day / 20 GB rolling audit recorder)."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import sys
import threading
from typing import Any, Dict, List, Optional

# Privacy screenshot skip rules (still logs window timeline, never captures screen pixels)
PRIVACY_SKIP_EXES = {
    "keepass.exe",
    "keepassxc.exe",
    "1password.exe",
    "bitwarden.exe",
    "enpass.exe",
}
# Always skipped across all visible screens (password managers & online banking)
PRIVACY_ALWAYS_SKIP_TITLE_KEYWORDS = [
    "网上银行",
    "个人网银",
    "密码管理",
    "password manager",
    "bitwarden",
    "1password",
    "keepass",
]
# Optional private/incognito browser skip keywords (user-toggleable in Settings)
PRIVACY_BROWSER_TITLE_KEYWORDS = [
    "inprivate",
    "无痕",
    "incognito",
]
PRIVACY_SKIP_TITLE_KEYWORDS = PRIVACY_ALWAYS_SKIP_TITLE_KEYWORDS + PRIVACY_BROWSER_TITLE_KEYWORDS

DEFAULT_PRIVACY_SETTINGS: Dict[str, Any] = {
    "skip_private_browser": True,
}

# Retention & storage hard limits (GiB = 1024^3 bytes; user-customizable via SQLite meta)
RETENTION_DAYS = 7
MAX_TOTAL_GB = 20.0
PRUNE_TRIGGER_GB = 19.2   # Default trigger threshold (~96% of 20 GiB)
PRUNE_TARGET_GB = 18.0    # Default target threshold (~90% of 20 GiB)
PRUNE_INTERVAL_SEC = 300  # Check disk budget every 5 minutes
MIN_FREE_DISK_BYTES = 2 * (1024 ** 3)  # Pause new media writes if drive free space < 2 GiB

DEFAULT_RETENTION_SETTINGS: Dict[str, Any] = {
    "retention_days": 7,     # Allowed: 1..365 days
    "max_total_gb": 20.0,    # Allowed: 1..500 GiB
}

VAULT_MARKER_FILENAME = ".pca_vault_marker"

# Capture tuning (optimized for ultra-low CPU & crisp dual-monitor readability)
WINDOW_POLL_SEC = 1.0       # Foreground window & lock/idle check interval
PROCESS_USB_POLL_SEC = 2.0  # Process diff & USB/drive mount check interval
FRAME_MIN_INTERVAL_SEC = 2.0  # Minimum seconds between regular frames
FRAME_KEEPALIVE_SEC = 30.0    # Force a keepalive frame if active & screen static for 30s
IDLE_PAUSE_SEC = 60.0         # Pause capture when idle >= 60s and screen static
FRAME_DIFF_THRESHOLD = 1.5    # 0..255 mean abs pixel diff on 64x32 grayscale thumb

# Image encoding (JPEG via libjpeg-turbo is ~8x faster than WebP, keeping CPU < 1%)
MAX_DUAL_WIDTH = 2560
MAX_SINGLE_WIDTH = 1920
JPEG_QUALITY = 80

# Webcam anti-tamper capture defaults (persisted & hot-editable in SQLite meta)
CAMERA_MAX_WIDTH = 1280
CAMERA_JPEG_QUALITY = 85
DEFAULT_CAMERA_SETTINGS: Dict[str, Any] = {
    "enabled": True,
    "idle_threshold_min": 10,   # Minutes of inactivity before input resume triggers capture (0.5..240)
    "cooldown_sec": 180,        # Anti-spam minimum seconds between non-urgent captures (10..3600)
    "lock_min_sec": 180,        # Minimum lock duration seconds before unlock triggers capture (0..3600)
    "on_idle_resume": True,     # Trigger when keyboard/mouse/touch resumes after long idle
    "on_unlock_wake": True,     # Trigger on long lock unlock or sleep/hibernate wake
    "on_usb": True,             # Trigger when USB storage or MTP phone is plugged in
    "on_pin_fuse": True,        # Trigger when 5 wrong dashboard PINs trip the fuse
}

# Exact path-component & filename ignore rules (fixes double-backslash raw-string bug R12)
IGNORE_DIR_NAMES = {
    "pc_activity_audit",
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".pytest_cache",
}
IGNORE_FILE_SUFFIXES = (
    ".tmp",
    ".crdownload",
    ".part",
    ".jenc",
    ".db-wal",
    ".db-shm",
)
IGNORE_FILE_PREFIXES = ("~$",)

BASE_IGNORE_SUBSTRINGS = [
    "\\pc_activity_audit\\",
    "\\.git\\",
    "\\__pycache__\\",
    "\\.venv\\",
    "\\node_modules\\",
    "\\~$",
    ".tmp",
    ".crdownload",
    ".part",
    ".jenc",
    ".db-wal",
    ".db-shm",
]


def is_path_ignored(path: str) -> bool:
    """Case-insensitive exact path-component, prefix, suffix, and own-directory ignore check."""
    if not path:
        return True
    try:
        norm = os.path.normcase(os.path.normpath(path))
    except Exception:
        norm = path.replace("/", "\\").lower()

    # 1. Own vault / app / mirror directories (exact directory prefix)
    cfg = get_config()
    for own_p in (cfg.data_dir, cfg.app_dir, cfg.mirror_log_path.parent):
        try:
            own_norm = os.path.normcase(os.path.normpath(str(own_p)))
        except Exception:
            continue
        if norm == own_norm or norm.startswith(own_norm + os.sep):
            return True

    # 2. Exact directory component matching (does NOT falsely match .github or node_modules_backup)
    parts = [p for p in norm.replace("/", "\\").split("\\") if p]
    for comp in parts[:-1]:
        if comp in IGNORE_DIR_NAMES:
            return True
    if parts and parts[-1] in IGNORE_DIR_NAMES:
        return True
    # Also ignore Windows user AppData\Local\Temp paths
    for idx in range(len(parts) - 2):
        if parts[idx] == "appdata" and parts[idx + 1] == "local" and parts[idx + 2] == "temp":
            return True

    # 3. Filename prefixes & suffixes
    fname = parts[-1] if parts else ""
    for pref in IGNORE_FILE_PREFIXES:
        if fname.startswith(pref):
            return True
    for suf in IGNORE_FILE_SUFFIXES:
        if fname.endswith(suf):
            return True
    return False

DEFAULT_MUTEX_NAME = "Local\\PCActivityAuditDaemonMutex"
DEFAULT_PIPE_NAME = r"\\.\pipe\PCActivityAuditControl"
DEFAULT_TASK_NAME = "PCActivityAuditDaemon"

_FOLDERID_DESKTOP = "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}"
_FOLDERID_DOCUMENTS = "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"
_FOLDERID_DOWNLOADS = "{374DE290-123F-4565-9164-39C4925E467B}"


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _get_known_folder(guid_str: str) -> Optional[Path]:
    """Resolve a Windows Known Folder path dynamically via SHGetKnownFolderPath."""
    try:
        ole32 = ctypes.windll.ole32
        shell32 = ctypes.windll.shell32
        g = _GUID()
        if ole32.CLSIDFromString(guid_str, ctypes.byref(g)) != 0:
            return None
        p_path = ctypes.c_wchar_p()
        hr = shell32.SHGetKnownFolderPath(ctypes.byref(g), 0, None, ctypes.byref(p_path))
        try:
            if hr == 0 and p_path.value:
                return Path(p_path.value)
        finally:
            if p_path:
                ole32.CoTaskMemFree(p_path)
    except Exception:
        pass
    return None


def _default_watch_paths() -> List[str]:
    paths: List[str] = []
    fallbacks = (
        (_FOLDERID_DESKTOP, Path.home() / "Desktop"),
        (_FOLDERID_DOCUMENTS, Path.home() / "Documents"),
        (_FOLDERID_DOWNLOADS, Path.home() / "Downloads"),
    )
    for guid, fb in fallbacks:
        resolved = _get_known_folder(guid) or fb
        s = str(resolved)
        if s and s not in paths:
            paths.append(s)
    return paths


def _get_local_appdata() -> Path:
    env_val = os.environ.get("LOCALAPPDATA", "").strip()
    if env_val:
        return Path(env_val)
    return Path.home() / "AppData" / "Local"


def _resolve_app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _load_config_json(app_dir: Path, local_app_root: Path) -> Dict[str, Any]:
    candidates: List[Path] = []
    env_cfg = os.environ.get("PC_AUDIT_CONFIG_PATH", "").strip()
    if env_cfg:
        candidates.append(Path(env_cfg))
    if getattr(sys, "frozen", False):
        candidates.append(app_dir / "config.json")
    candidates.append(local_app_root / "config.json")

    for cand in candidates:
        try:
            if cand.is_file():
                parsed = json.loads(cand.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    return parsed
        except Exception:
            continue
    return {}


def _dedupe_strs(items: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for item in items:
        s = str(item).strip()
        if not s:
            continue
        low = s.lower()
        if low not in seen:
            seen.add(low)
            out.append(s)
    return out


@dataclass(frozen=True)
class AppConfig:
    app_dir: Path
    install_dir: Path
    data_dir: Path
    frames_dir: Path
    camera_dir: Path
    db_path: Path
    log_path: Path
    pid_file: Path
    mirror_log_path: Path
    watch_paths: List[str] = field(default_factory=list)
    watch_ignore_substrings: List[str] = field(default_factory=list)
    mutex_name: str = DEFAULT_MUTEX_NAME
    pipe_name: str = DEFAULT_PIPE_NAME
    task_name: str = DEFAULT_TASK_NAME


_CFG_LOCK = threading.RLock()
_CURRENT_CFG: Optional[AppConfig] = None

# Module-level compatibility bindings (kept dynamically synchronized by reload_config)
APP_DIR: Path = _resolve_app_dir()
INSTALL_DIR: Path = APP_DIR
DATA_DIR: Path = _get_local_appdata() / "PCActivityAudit" / "Vault"
FRAMES_DIR: Path = DATA_DIR / "frames"
CAMERA_DIR: Path = DATA_DIR / "camera"
DB_PATH: Path = DATA_DIR / "audit.db"
LOG_PATH: Path = DATA_DIR / "service.log"
PID_FILE: Path = DATA_DIR / "daemon.pid"
MIRROR_LOG_PATH: Path = _get_local_appdata() / "PCActivityAudit" / "Mirror" / "audit_mirror.log"
WATCH_PATHS: List[str] = []
WATCH_IGNORE_SUBSTRINGS: List[str] = list(BASE_IGNORE_SUBSTRINGS)
MUTEX_NAME: str = DEFAULT_MUTEX_NAME
PIPE_NAME: str = DEFAULT_PIPE_NAME
TASK_NAME: str = DEFAULT_TASK_NAME


def _build_config() -> AppConfig:
    app_dir = _resolve_app_dir()
    local_app_root = _get_local_appdata() / "PCActivityAudit"
    file_cfg = _load_config_json(app_dir, local_app_root)

    env_data = os.environ.get("PC_AUDIT_DATA_DIR", "").strip()
    if env_data:
        data_dir = Path(env_data)
    elif file_cfg.get("data_dir"):
        data_dir = Path(str(file_cfg["data_dir"]))
    else:
        data_dir = local_app_root / "Vault"

    env_mirror = os.environ.get("PC_AUDIT_MIRROR_LOG", "").strip()
    if env_mirror:
        mirror_log_path = Path(env_mirror)
    elif file_cfg.get("mirror_log_path"):
        mirror_log_path = Path(str(file_cfg["mirror_log_path"]))
    else:
        mirror_log_path = local_app_root / "Mirror" / "audit_mirror.log"

    env_watch = os.environ.get("PC_AUDIT_WATCH_PATHS", "").strip()
    if env_watch:
        watch_paths = [p.strip() for p in env_watch.split(os.pathsep) if p.strip()]
    elif isinstance(file_cfg.get("watch_paths"), list) and file_cfg["watch_paths"]:
        watch_paths = [str(p).strip() for p in file_cfg["watch_paths"] if str(p).strip()]
    else:
        watch_paths = _default_watch_paths()

    env_mutex = os.environ.get("PC_AUDIT_MUTEX_NAME", "").strip()
    mutex_name = env_mutex or str(file_cfg.get("mutex_name") or DEFAULT_MUTEX_NAME)

    env_pipe = os.environ.get("PC_AUDIT_PIPE_NAME", "").strip()
    pipe_name = env_pipe or str(file_cfg.get("pipe_name") or DEFAULT_PIPE_NAME)

    env_task = os.environ.get("PC_AUDIT_TASK_NAME", "").strip()
    task_name = env_task or str(file_cfg.get("task_name") or DEFAULT_TASK_NAME)
    install_dir = Path(str(file_cfg["install_dir"])) if file_cfg.get("install_dir") else app_dir

    ignores = _dedupe_strs(
        list(BASE_IGNORE_SUBSTRINGS)
        + [
            str(data_dir),
            str(app_dir),
            str(mirror_log_path.parent),
        ]
    )

    return AppConfig(
        app_dir=app_dir,
        install_dir=install_dir,
        data_dir=data_dir,
        frames_dir=data_dir / "frames",
        camera_dir=data_dir / "camera",
        db_path=data_dir / "audit.db",
        log_path=data_dir / "service.log",
        pid_file=data_dir / "daemon.pid",
        mirror_log_path=mirror_log_path,
        watch_paths=watch_paths,
        watch_ignore_substrings=ignores,
        mutex_name=mutex_name,
        pipe_name=pipe_name,
        task_name=task_name,
    )


def reload_config() -> AppConfig:
    """Recompute AppConfig from env/config.json/Known Folders and sync module attributes."""
    global _CURRENT_CFG
    global APP_DIR, INSTALL_DIR, DATA_DIR, FRAMES_DIR, CAMERA_DIR
    global DB_PATH, LOG_PATH, PID_FILE, MIRROR_LOG_PATH
    global WATCH_PATHS, WATCH_IGNORE_SUBSTRINGS, MUTEX_NAME, PIPE_NAME, TASK_NAME

    with _CFG_LOCK:
        cfg = _build_config()
        _CURRENT_CFG = cfg
        APP_DIR = cfg.app_dir
        INSTALL_DIR = cfg.install_dir
        DATA_DIR = cfg.data_dir
        FRAMES_DIR = cfg.frames_dir
        CAMERA_DIR = cfg.camera_dir
        DB_PATH = cfg.db_path
        LOG_PATH = cfg.log_path
        PID_FILE = cfg.pid_file
        MIRROR_LOG_PATH = cfg.mirror_log_path
        WATCH_PATHS = list(cfg.watch_paths)
        WATCH_IGNORE_SUBSTRINGS = list(cfg.watch_ignore_substrings)
        MUTEX_NAME = cfg.mutex_name
        PIPE_NAME = cfg.pipe_name
        TASK_NAME = cfg.task_name
        return cfg


def get_config() -> AppConfig:
    """Return current AppConfig, initializing on first access."""
    with _CFG_LOCK:
        if _CURRENT_CFG is None:
            return reload_config()
        return _CURRENT_CFG


def get_task_name() -> str:
    """Return the configured Windows Scheduled Task name."""
    return get_config().task_name


reload_config()
