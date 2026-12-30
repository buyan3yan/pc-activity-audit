"""Core low-overhead PC Activity Audit daemon.

Combines:
1. System / Lock / Unlock / Idle / Sleep-Wake / Windows Event Log auditing
2. 1-second foreground application & window title timeline (no raw keystroke logging)
3. PID-diff process start auditing
4. USB & external drive (including USB SSDs) mount / eject real-time alerts
5. Key folder file-change monitoring (Desktop / Documents / Downloads)
6. Dual-monitor aware low-CPU differential screen recorder (RAM-encrypted .jenc, BelowNormal priority)
7. Strict dual-limit auto-rotation (<= 7 days AND <= 20 GB)
8. Local DACL-hardened Named Pipe IPC control server
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import datetime
import io
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import shutil
import signal
import string
import threading
import time
from typing import Any, Dict, Optional, Set, Tuple

import psutil
from PIL import Image, ImageChops, ImageGrab, ImageStat
import pythoncom
import win32com.client
import win32gui
import win32process
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

import config
from camera_audit import CameraAuditManager
from db import AuditDB
from device_audit import ClipboardFileCopyMonitor, list_present_usb_wpd_devices
from ipc import ControlPipeServer
from retention import check_disk_free_bytes, compute_dir_size_bytes, enforce_retention
from security_acl import atomic_write_bytes, atomic_write_text, harden_private_dir
from vault_crypto import encrypt_frame_bytes, load_public_key
from win_events import sync_windows_events
from win_hook import WinEventTracker

# Suppress noisy OS internal plumbing from process start/exit log
NOISY_PROCESSES = {
    "conhost.exe",
    "svchost.exe",
    "wmiprvse.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "backgroundtaskhost.exe",
    "runtimebroker.exe",
    "dllhost.exe",
    "audiodg.exe",
    "textinputhost.exe",
    "smartscreen.exe",
    "taskhostw.exe",
    "mousocoreworker.exe",
    "sppsvc.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "compattelrunner.exe",
    "musnotifyicon.exe",
    "musnotification.exe",
    "werfault.exe",
    "consent.exe",
    "ctfmon.exe",
    "fontdrvhost.exe",
    "sihost.exe",
}

SUSPICIOUS_PROC_NAMES = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "regedit.exe",
    "taskmgr.exe",
    "mmc.exe",
    "diskmgmt.msc",
    "robocopy.exe",
    "xcopy.exe",
}

DRIVE_TYPE_NAMES = {
    0: "Unknown",
    1: "NoRootDir",
    2: "Removable",
    3: "Fixed/USB-SSD",
    4: "Network",
    5: "CD-ROM",
    6: "RAMDisk",
}

_SKIP_DRIVE_IO_TYPES = {4, 5}  # DRIVE_REMOTE, DRIVE_CDROM
_SPAN_FLUSH_INTERVAL_SEC = 15.0


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]


def setup_logging() -> logging.Logger:
    Path(config.DATA_DIR).mkdir(parents=True, exist_ok=True)
    root = logging.getLogger("audit")
    root.setLevel(logging.INFO)
    if not root.handlers:
        fh = RotatingFileHandler(
            str(config.LOG_PATH),
            maxBytes=5 * 1024 * 1024,
            backupCount=2,
            encoding="utf-8",
        )
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        fh.setFormatter(fmt)
        root.addHandler(fh)
    return root


def set_low_priority_and_dpi() -> None:
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
        ctypes.windll.user32.SetProcessDpiAwarenessContext(-4)
    except Exception:
        pass
    try:
        psutil.Process(os.getpid()).nice(psutil.BELOW_NORMAL_PRIORITY_CLASS)
    except Exception:
        pass


def get_idle_seconds() -> float:
    lii = LASTINPUTINFO()
    lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
    if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
        tick = ctypes.windll.kernel32.GetTickCount()
        elapsed_ms = (tick - lii.dwTime) & 0xFFFFFFFF
        return elapsed_ms / 1000.0
    return 0.0


def is_workstation_locked() -> bool:
    """Detect Windows Lock Screen / Secure Desktop without admin privileges."""
    user32 = ctypes.windll.user32
    hdesk = user32.OpenInputDesktop(0, False, 0x0001)  # DESKTOP_READOBJECTS
    if not hdesk:
        return True
    try:
        buf = ctypes.create_unicode_buffer(64)
        needed = wintypes.DWORD(0)
        ok = user32.GetUserObjectInformationW(hdesk, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed))
        if not ok:
            return False
        return buf.value.lower() != "default"
    finally:
        user32.CloseDesktop(hdesk)


def get_logical_drives_info() -> Dict[str, Dict[str, object]]:
    """Return map of currently mounted drive letters, skipping slow I/O on Network/CD-ROM drives."""
    drives: Dict[str, Dict[str, object]] = {}
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    for idx, letter in enumerate(string.ascii_uppercase):
        if not (mask & (1 << idx)):
            continue
        root = f"{letter}:\\"
        dtype = ctypes.windll.kernel32.GetDriveTypeW(root)
        if dtype in _SKIP_DRIVE_IO_TYPES:
            drives[letter] = {
                "letter": letter,
                "type_id": dtype,
                "type_name": DRIVE_TYPE_NAMES.get(dtype, "Other"),
                "label": "",
                "total_gb": 0.0,
                "ready": False,
            }
            continue
        vol_buf = ctypes.create_unicode_buffer(128)
        fs_buf = ctypes.create_unicode_buffer(64)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            root, vol_buf, len(vol_buf), None, None, None, fs_buf, len(fs_buf)
        )
        label = vol_buf.value if ok else ""
        total_gb = 0.0
        if ok:
            try:
                usage = shutil.disk_usage(root)
                total_gb = round(usage.total / (1024 ** 3), 1)
            except OSError:
                pass
        drives[letter] = {
            "letter": letter,
            "type_id": dtype,
            "type_name": DRIVE_TYPE_NAMES.get(dtype, "Other"),
            "label": label,
            "total_gb": total_gb,
            "ready": bool(ok),
        }
    return drives


class FolderAuditHandler(FileSystemEventHandler):
    """Debounced file-change observer for key personal directories."""

    def __init__(self, db: AuditDB, trigger_frame_cb):
        super().__init__()
        self.db = db
        self.trigger_frame_cb = trigger_frame_cb
        self._recent: Dict[Tuple[str, str], float] = {}
        self._lock = threading.Lock()

    def _should_ignore(self, path: str) -> bool:
        return config.is_path_ignored(path)

    def _record(self, event_type: str, path: str, dest: str = "") -> None:
        if self._should_ignore(path) or (dest and self._should_ignore(dest)):
            return
        now = time.time()
        key = (event_type, path)
        with self._lock:
            last = self._recent.get(key, 0.0)
            if now - last < 3.0:
                return
            self._recent[key] = now
            last_prune = getattr(self, "_last_recent_prune", 0.0)
            if (len(self._recent) > 1000 and (now - last_prune) >= 15.0) or len(self._recent) > 4000:
                cutoff = now - 30.0
                self._recent = {k: v for k, v in self._recent.items() if v >= cutoff}
                self._last_recent_prune = now

        day = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")
        fname = os.path.basename(path)
        if event_type == "FILE_MOVED":
            summary = f"移动或重命名文件：{fname} → {os.path.basename(dest)}"
            detail = f"{path} -> {dest}"
            sev = "warn"
        elif event_type == "FILE_DELETED":
            summary = f"删除文件：{fname}"
            detail = path
            sev = "warn"
        elif event_type == "FILE_CREATED":
            summary = f"新建文件：{fname}"
            detail = path
            sev = "info"
        else:
            summary = f"修改文件：{fname}"
            detail = path
            sev = "info"

        self.db.insert_event(
            ts=now,
            day=day,
            category="file",
            event_type=event_type,
            summary=summary,
            detail=detail,
            severity=sev,
        )
        if event_type in ("FILE_DELETED", "FILE_MOVED"):
            self.trigger_frame_cb("file_alert")

    def on_created(self, event):
        if not event.is_directory:
            self._record("FILE_CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._record("FILE_MODIFIED", event.src_path)

    def on_deleted(self, event):
        self._record("FILE_DELETED", event.src_path)

    def on_moved(self, event):
        self._record("FILE_MOVED", event.src_path, getattr(event, "dest_path", ""))


def _resolve_lnk_target(lnk_path: str) -> str:
    """Resolve a Windows .lnk shortcut to its real target path safely in a worker thread."""
    pythoncom.CoInitialize()
    try:
        shell = win32com.client.Dispatch("WScript.Shell")
        sc = shell.CreateShortcut(lnk_path)
        return (sc.TargetPath or "").strip()
    except Exception:
        return ""
    finally:
        pythoncom.CoUninitialize()


class RecentOpenHandler(FileSystemEventHandler):
    """Watch Windows Recent folder to capture read-only file opens with full real path."""

    def __init__(self, db: AuditDB, trigger_frame_cb):
        super().__init__()
        self.db = db
        self.trigger_frame_cb = trigger_frame_cb
        self._recent: Dict[str, float] = {}
        self._lock = threading.Lock()

    def _handle_lnk(self, path: str) -> None:
        if not path.lower().endswith(".lnk"):
            return
        now = time.time()
        time.sleep(0.08)
        target = _resolve_lnk_target(path)
        if not target:
            return
        if config.is_path_ignored(target):
            return
        low = target.lower()

        with self._lock:
            last = self._recent.get(low, 0.0)
            if now - last < 10.0:
                return
            self._recent[low] = now
            if len(self._recent) > 500:
                cutoff = now - 60.0
                self._recent = {k: v for k, v in self._recent.items() if v >= cutoff}

        dt = datetime.datetime.fromtimestamp(now)
        day = dt.strftime("%Y-%m-%d")
        fname = os.path.basename(target.rstrip("\\/")) or target
        is_night = 0 <= dt.hour < 7
        sev = "alert" if is_night else "info"
        note = "（深夜时段）" if is_night else ""
        self.db.insert_event(
            ts=now,
            day=day,
            category="file",
            event_type="FILE_OPENED",
            summary=f"打开文件{note}：{fname}",
            detail=target,
            severity=sev,
        )
        self.trigger_frame_cb("window_change")

    def on_created(self, event):
        if not event.is_directory:
            self._handle_lnk(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._handle_lnk(event.src_path)


class ActivityAuditDaemon:
    def __init__(self):
        self.logger = setup_logging()
        self.db = AuditDB(config.DB_PATH)
        self.stop_event = threading.Event()
        self._purge_pause_event = threading.Event()
        self._capture_lock = threading.Lock()

        self._pid_cache: Dict[int, Tuple[str, str]] = {}
        self._span_lock = threading.Lock()
        self._active_span_id: Optional[int] = None
        self._active_span_key: Optional[Tuple[str, str, str, bool, bool]] = None
        self._active_span_start_ts: float = 0.0
        self._last_span_flush: float = 0.0

        self._last_locked: Optional[bool] = None
        self._lock_start_ts: float = 0.0
        self._last_idle_flag: bool = False
        self._peak_idle_sec: float = 0.0
        self._pending_wake_photo: bool = False
        self._last_wall: float = time.time()
        self._last_mono: float = time.monotonic()
        self._last_power_resume_ts: float = 0.0

        self.camera = CameraAuditManager(self.db, pause_event=self._purge_pause_event)

        self._known_pids: Dict[int, Tuple[str, str]] = {}
        self._recent_proc_starts: Dict[str, float] = {}
        self._known_drives: Dict[str, Dict[str, object]] = {}
        self._known_usb_devices: Dict[str, str] = {}
        self._clipboard_mon = ClipboardFileCopyMonitor()
        self._dynamic_watches: Dict[str, object] = {}
        self._file_handler: Optional[FolderAuditHandler] = None

        # Screen capture & privacy/quota cache state
        self._last_thumb: Optional[Image.Image] = None
        self._last_frame_ts: float = 0.0
        self._last_grab_attempt_ts: float = 0.0
        self._static_streak: int = 0
        self._pending_trigger: Optional[str] = None
        self._trigger_lock = threading.Lock()
        self._current_exe: str = ""
        self._current_title: str = ""
        self._vault_pub = load_public_key()
        self._last_no_vault_warn_ts: float = 0.0
        self._privacy_cache: Dict[str, Any] = self.db.get_privacy_settings()
        self._privacy_loaded_at: float = time.monotonic()
        self._quota_paused: bool = self.db.get_meta("quota_paused", "0") == "1"
        self._quota_checked_at: float = 0.0

        self._observer: Optional[Observer] = None
        self._win_hook: Optional[WinEventTracker] = None
        self._pipe_server: Optional[ControlPipeServer] = None
        self._self_proc = psutil.Process(os.getpid())
        try:
            self._self_proc.cpu_percent(interval=None)
        except Exception:
            pass

    def request_frame(self, reason: str) -> None:
        with self._trigger_lock:
            if self._pending_trigger in ("unlock", "usb", "file_alert"):
                return
            self._pending_trigger = reason

    def _get_proc_info(self, pid: int) -> Tuple[str, str]:
        if pid <= 0:
            return ("", "")
        cached = self._pid_cache.get(pid)
        if cached is not None:
            return cached
        try:
            p = psutil.Process(pid)
            name = p.name() or ""
            try:
                exe = p.exe() or ""
            except Exception:
                exe = ""
            res = (name, exe)
            if len(self._pid_cache) > 512:
                self._pid_cache.clear()
            self._pid_cache[pid] = res
            return res
        except Exception:
            return ("", "")

    def _get_foreground_window(self) -> Tuple[str, str, str]:
        try:
            hwnd = win32gui.GetForegroundWindow()
            if not hwnd:
                return ("", "", "")
            title = (win32gui.GetWindowText(hwnd) or "").strip()
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            name, exe = self._get_proc_info(pid)
            return (name, exe, title[:300])
        except Exception:
            return ("", "", "")

    def _poll_window_and_state(self) -> None:
        if self._purge_pause_event.is_set():
            return
        now = time.time()
        mono = time.monotonic()
        day = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")

        locked = is_workstation_locked()
        idle_sec = get_idle_seconds()
        is_idle = (not locked) and (idle_sec >= config.IDLE_PAUSE_SEC)

        # If daemon starts while already locked, initialize _lock_start_ts accurately
        if self._last_locked is None:
            self._last_locked = locked
            if locked:
                self._lock_start_ts = now

        # Detect sleep/hibernate resume via wall-vs-monotonic clock jump (supplements WM_POWERBROADCAST)
        wall_delta = now - self._last_wall
        mono_delta = mono - self._last_mono
        if wall_delta - mono_delta > 20.0 and (now - self._last_power_resume_ts) > 15.0:
            self._last_power_resume_ts = now
            slept_sec = int(wall_delta - mono_delta)
            self.db.insert_event(
                ts=now,
                day=day,
                category="security",
                event_type="SLEEP_RESUME",
                summary=f"系统从睡眠或休眠唤醒（休眠约 {slept_sec // 60} 分钟）",
                detail=f"wall_delta={wall_delta:.1f}s, mono_delta={mono_delta:.1f}s",
                severity="warn",
            )
            self.request_frame("unlock")
            if locked:
                self._pending_wake_photo = True
            else:
                self.camera.capture_async(
                    "unlock_wake",
                    f"系统从睡眠或休眠唤醒（休眠约 {slept_sec // 60} 分钟）",
                    delay_sec=2.0,
                )
        self._last_wall = now
        self._last_mono = mono

        # Lock / Unlock transitions (distinguishing short secure-desktop flashes < 15s)
        if locked != self._last_locked:
            if locked:
                self._lock_start_ts = now
                self._peak_idle_sec = 0.0
                self.db.insert_event(
                    ts=now, day=day, category="security", event_type="SCREEN_LOCK",
                    summary="屏幕已锁定或进入安全桌面", detail="", severity="info"
                )
            else:
                lock_dur = (now - self._lock_start_ts) if self._lock_start_ts > 0 else 0.0
                hour_int = datetime.datetime.fromtimestamp(now).hour
                is_night = 0 <= hour_int < 7
                if lock_dur < 15.0:
                    ev_t = "UAC_OR_SHORT_UNLOCK"
                    sev = "alert" if is_night else "warn"
                    summary = f"短暂进入安全桌面（停留 {lock_dur:.1f} 秒）"
                else:
                    ev_t = "SCREEN_UNLOCK"
                    sev = "alert" if is_night else "warn"
                    note = "（深夜时段）" if is_night else ""
                    summary = f"屏幕已解锁进入桌面{note}（锁定 {int(lock_dur // 60)} 分 {int(lock_dur % 60)} 秒）"
                self.db.insert_event(
                    ts=now, day=day, category="security", event_type=ev_t,
                    summary=summary, detail=f"lock_duration_sec={lock_dur:.1f}", severity=sev
                )
                self.request_frame("unlock")
                was_wake = self._pending_wake_photo
                self._pending_wake_photo = False
                cam_cfg = self.camera.get_settings()
                lock_min_sec = float(cam_cfg.get("lock_min_sec", 180))
                if was_wake or (ev_t == "SCREEN_UNLOCK" and lock_dur >= lock_min_sec):
                    cam_reason = (
                        "睡眠唤醒后解锁进入桌面"
                        if was_wake
                        else f"锁屏 {int(lock_dur // 60)} 分 {int(lock_dur % 60)} 秒后解锁"
                    )
                    self.camera.capture_async("unlock_wake", cam_reason, delay_sec=1.8)
        self._last_locked = locked

        # Customizable long-inactivity -> touch/mouse/keyboard resume camera trigger
        if locked:
            self._peak_idle_sec = 0.0
        else:
            if idle_sec + 2.0 < self._peak_idle_sec:
                cam_cfg = self.camera.get_settings()
                idle_thresh_sec = float(cam_cfg.get("idle_threshold_min", 10)) * 60.0
                if self._peak_idle_sec >= idle_thresh_sec:
                    peak_i = int(self._peak_idle_sec)
                    if peak_i >= 60:
                        dur_txt = f"{peak_i // 60} 分 {peak_i % 60} 秒"
                    else:
                        dur_txt = f"{peak_i} 秒"
                    self.camera.capture_async(
                        "idle_resume",
                        f"静置 {dur_txt} 后恢复输入操作",
                        delay_sec=0.25,
                    )
                self._peak_idle_sec = idle_sec
            elif idle_sec > self._peak_idle_sec:
                self._peak_idle_sec = idle_sec

        # Idle transitions
        if is_idle != self._last_idle_flag:
            if is_idle:
                self.db.insert_event(
                    ts=now, day=day, category="activity", event_type="IDLE_START",
                    summary=f"无操作超过 {int(config.IDLE_PAUSE_SEC)} 秒，已暂停屏幕记录",
                    detail="", severity="info"
                )
            else:
                self.db.insert_event(
                    ts=now, day=day, category="activity", event_type="IDLE_END",
                    summary="检测到输入活动，已恢复屏幕记录", detail="", severity="info"
                )
                self.request_frame("activity")
            self._last_idle_flag = is_idle

        if locked:
            exe_name, exe_path, title = ("LockApp", "", "[锁屏界面]")
        else:
            exe_name, exe_path, title = self._get_foreground_window()

        self._current_exe = exe_name
        self._current_title = title

        self._record_window_span(now, day, exe_name, exe_path, title, is_idle, locked)

        # Check clipboard CF_HDROP (file-copy paths ONLY, never reads text/passwords)
        if not locked:
            copied_files = self._clipboard_mon.poll()
            if copied_files:
                hour_int = datetime.datetime.fromtimestamp(now).hour
                sev = "alert" if (0 <= hour_int < 7) else "warn"
                preview = ", ".join(os.path.basename(p.rstrip("\\/")) or p for p in copied_files[:3])
                more = f" 等 {len(copied_files)} 项" if len(copied_files) > 3 else ""
                self.db.insert_event(
                    ts=now,
                    day=day,
                    category="file",
                    event_type="FILE_COPIED",
                    summary=f"文件已进入剪贴板（目标位置未知）：{preview}{more}",
                    detail=" | ".join(copied_files)[:600],
                    severity=sev,
                )
                self.request_frame("file_alert")

        if not locked and not is_idle:
            self._maybe_capture_frame(now, day)

    def _on_power_resume(self, ts: float, info: str) -> None:
        """Native WM_POWERBROADCAST wake handler (captures S0ix Modern Standby & S3 sleep resumes)."""
        if self._purge_pause_event.is_set():
            return
        if ts - self._last_power_resume_ts <= 15.0:
            return
        self._last_power_resume_ts = ts
        slept = 0
        if ":" in info:
            try:
                slept = int(info.rsplit(":", 1)[-1])
            except Exception:
                slept = 0
        day = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d")
        note = f"（休眠约 {slept // 60} 分钟）" if slept >= 60 else ""
        self.db.insert_event(
            ts=ts,
            day=day,
            category="security",
            event_type="SLEEP_RESUME",
            summary=f"系统从待机或睡眠唤醒{note}",
            detail=f"WM_POWERBROADCAST | {info}",
            severity="warn",
        )
        self.request_frame("unlock")
        if is_workstation_locked():
            self._pending_wake_photo = True
        else:
            self.camera.capture_async("unlock_wake", f"系统从待机或睡眠唤醒{note}", delay_sec=2.0)

    def _record_window_span(
        self,
        now: float,
        day: str,
        exe_name: str,
        exe_path: str,
        title: str,
        is_idle: bool,
        is_locked: bool,
    ) -> None:
        if self._purge_pause_event.is_set():
            return
        key = (day, exe_name, title, is_idle, is_locked)
        changed = False
        with self._span_lock:
            # R10 fix: monotonic guard prevents out-of-order hook events from creating negative spans
            eff_now = max(float(now), self._active_span_start_ts)
            if key == self._active_span_key and self._active_span_id is not None:
                if eff_now - self._last_span_flush >= _SPAN_FLUSH_INTERVAL_SEC:
                    self.db.extend_window_span(self._active_span_id, eff_now)
                    self._last_span_flush = eff_now
            else:
                if self._active_span_id is not None:
                    self.db.extend_window_span(self._active_span_id, max(eff_now, self._active_span_start_ts))
                self._active_span_id = self.db.insert_window_span(
                    start_ts=eff_now,
                    end_ts=eff_now + 0.5,
                    day=day,
                    exe_name=exe_name,
                    exe_path=exe_path,
                    window_title=title,
                    is_idle=is_idle,
                    is_locked=is_locked,
                )
                self._active_span_key = key
                self._active_span_start_ts = eff_now
                self._last_span_flush = eff_now
                changed = True
        if changed and not is_locked and not is_idle and exe_name:
            self.request_frame("window_change")

    def _on_folder_opened(self, ts: float, folder_name: str, full_path: str) -> None:
        if self._purge_pause_event.is_set():
            return
        dt = datetime.datetime.fromtimestamp(ts)
        day = dt.strftime("%Y-%m-%d")
        is_night = 0 <= dt.hour < 7
        sev = "alert" if is_night else "info"
        note = "（深夜时段）" if is_night else ""
        self.db.insert_event(
            ts=ts,
            day=day,
            category="file",
            event_type="FOLDER_OPENED",
            summary=f"打开文件夹{note}：{folder_name}",
            detail=full_path,
            severity=sev,
        )
        self.request_frame("window_change")

    def _on_instant_window(self, ts: float, hwnd: int, title: str) -> None:
        if self._last_locked or self._purge_pause_event.is_set():
            return
        try:
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
            exe_name, exe_path = self._get_proc_info(pid)
        except Exception:
            return
        if not exe_name:
            return
        day = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d")
        self._current_exe = exe_name
        self._current_title = title
        self._record_window_span(ts, day, exe_name, exe_path, title, False, False)

    def _get_privacy_settings(self, force_reload: bool = False) -> Dict[str, Any]:
        now_m = time.monotonic()
        if force_reload or (now_m - self._privacy_loaded_at >= 3.0):
            self._privacy_cache = self.db.get_privacy_settings()
            self._privacy_loaded_at = now_m
        return self._privacy_cache

    def _matches_privacy_rule(self, exe_name: str, title: str, skip_private_browser: bool) -> bool:
        exe_low = (exe_name or "").lower()
        if exe_low in config.PRIVACY_SKIP_EXES:
            return True
        title_low = (title or "").lower()
        for kw in config.PRIVACY_ALWAYS_SKIP_TITLE_KEYWORDS:
            if kw in title_low:
                return True
        if skip_private_browser:
            for kw in config.PRIVACY_BROWSER_TITLE_KEYWORDS:
                if kw in title_low:
                    return True
        return False

    @staticmethod
    def _is_window_cloaked(hwnd: int) -> bool:
        try:
            dwmapi = ctypes.windll.dwmapi
            cloaked = wintypes.DWORD(0)
            # DWMWA_CLOAKED = 14 (identifies windows hidden on other virtual desktops / suspended UWP)
            hr = dwmapi.DwmGetWindowAttribute(hwnd, 14, ctypes.byref(cloaked), ctypes.sizeof(cloaked))
            return hr == 0 and cloaked.value != 0
        except Exception:
            return False

    def _is_privacy_window(self) -> bool:
        """Check foreground AND all visible non-minimized top-level windows across all monitors."""
        skip_browser = bool(self._get_privacy_settings().get("skip_private_browser", True))
        if self._matches_privacy_rule(self._current_exe, self._current_title, skip_browser):
            return True

        # Enumerate all visible, non-iconic, non-cloaked top-level windows across primary & secondary displays
        found = [False]

        def _enum_cb(hwnd, _lparam):
            if found[0]:
                return False
            try:
                if not win32gui.IsWindowVisible(hwnd) or win32gui.IsIconic(hwnd):
                    return True
                title = (win32gui.GetWindowText(hwnd) or "").strip()
                if not title:
                    return True
                left, top, right, bottom = win32gui.GetWindowRect(hwnd)
                if (right - left) < 40 or (bottom - top) < 40:
                    return True
                if self._is_window_cloaked(hwnd):
                    return True
                _, pid = win32process.GetWindowThreadProcessId(hwnd)
                exe_name, _ = self._get_proc_info(pid)
                if self._matches_privacy_rule(exe_name, title, skip_browser):
                    found[0] = True
                    return False
            except Exception:
                pass
            return True

        try:
            win32gui.EnumWindows(_enum_cb, None)
        except Exception:
            pass
        return found[0]

    def _is_media_quota_paused(self, now: float) -> bool:
        if now - self._quota_checked_at >= 15.0:
            self._quota_checked_at = now
            paused_flag = self.db.get_meta("quota_paused", "0") == "1"
            free_bytes = check_disk_free_bytes(Path(config.DATA_DIR))
            low_disk = free_bytes < int(config.MIN_FREE_DISK_BYTES)
            self._quota_paused = paused_flag or low_disk
            if low_disk and not paused_flag:
                self.db.set_meta("quota_paused", "1")
                self.db.set_meta(
                    "quota_status_msg",
                    f"磁盘可用空间低于 2 GiB（剩余 {free_bytes / (1024 ** 3):.2f} GiB），已暂停新增截屏与抓拍",
                )
        return self._quota_paused

    def _maybe_capture_frame(self, now: float, day: str) -> None:
        if self._purge_pause_event.is_set():
            return
        if self._is_media_quota_paused(now):
            with self._trigger_lock:
                self._pending_trigger = None
            return
        if self._is_privacy_window():
            with self._trigger_lock:
                self._pending_trigger = None
            return

        with self._trigger_lock:
            trigger = self._pending_trigger
            self._pending_trigger = None

        elapsed = now - self._last_frame_ts
        attempt_elapsed = now - self._last_grab_attempt_ts
        is_urgent = trigger in ("unlock", "usb", "file_alert")
        force_keepalive = elapsed >= config.FRAME_KEEPALIVE_SEC

        if not is_urgent:
            if trigger == "window_change":
                if elapsed < 1.2:
                    with self._trigger_lock:
                        self._pending_trigger = trigger
                    return
            else:
                # 7.1 fix: throttle repeated grabs on static screens (2s -> 4s -> 6s backoff)
                backoff_mult = 1 + min(2, self._static_streak // 3)
                attempt_min_gap = min(6.0, float(config.FRAME_MIN_INTERVAL_SEC) * backoff_mult)
                if not force_keepalive and (elapsed < config.FRAME_MIN_INTERVAL_SEC or attempt_elapsed < attempt_min_gap):
                    return

        # Strict zero-plaintext screen policy: refuse plaintext .jpg writes until vault_pub.key exists
        if self._vault_pub is None:
            self._vault_pub = load_public_key()
        if self._vault_pub is None:
            if now - getattr(self, "_last_no_vault_warn_ts", 0.0) >= 300.0:
                self._last_no_vault_warn_ts = now
                self.logger.warning(
                    "Screen capture paused: vault_pub.key not initialized yet (strict zero-plaintext policy). "
                    "Please initialize the Two-Tier Vault in PCActivityAudit GUI."
                )
            return

        with self._capture_lock:
            if self._purge_pause_event.is_set():
                return
            self._last_grab_attempt_ts = now
            try:
                img = ImageGrab.grab(all_screens=True)
            except Exception:
                return

            thumb = img.resize((64, 32), Image.Resampling.BILINEAR).convert("L")
            diff_val = 999.0
            if self._last_thumb is not None:
                diff_img = ImageChops.difference(thumb, self._last_thumb)
                diff_val = float(ImageStat.Stat(diff_img).mean[0])

            if not is_urgent and trigger != "window_change" and diff_val < config.FRAME_DIFF_THRESHOLD and not force_keepalive:
                self._static_streak = min(30, self._static_streak + 1)
                return

            self._static_streak = 0
            w, h = img.size
            max_w = config.MAX_DUAL_WIDTH if w > 2600 else config.MAX_SINGLE_WIDTH
            if w > max_w:
                scale = max_w / float(w)
                img = img.resize((int(w * scale), int(h * scale)), Image.Resampling.BILINEAR)
            if img.mode != "RGB":
                img = img.convert("RGB")

            dt = datetime.datetime.fromtimestamp(now)
            hour = dt.strftime("%H")
            out_dir = Path(config.FRAMES_DIR) / day / hour
            out_dir.mkdir(parents=True, exist_ok=True)

            buf = io.BytesIO()
            img.save(buf, format="JPEG", quality=config.JPEG_QUALITY, optimize=False)
            raw_bytes = buf.getvalue()

            payload = encrypt_frame_bytes(raw_bytes, self._vault_pub)
            fname = dt.strftime("%H%M%S_") + f"{dt.microsecond // 1000:03d}.jenc"
            out_path = out_dir / fname
            atomic_write_bytes(out_path, payload)

            rel_path = f"{day}/{hour}/{fname}"
            reason = trigger or ("keepalive" if force_keepalive and diff_val < config.FRAME_DIFF_THRESHOLD else "change")
            self.db.insert_frame(
                ts=now,
                day=day,
                hour=hour,
                rel_path=rel_path,
                size_bytes=len(payload),
                width=img.size[0],
                height=img.size[1],
                exe_name=self._current_exe,
                window_title=self._current_title,
                trigger=reason,
            )
            self._last_thumb = thumb
            self._last_frame_ts = now

    def _init_process_and_drive_baseline(self) -> None:
        self._known_drives = get_logical_drives_info()
        self._known_usb_devices = list_present_usb_wpd_devices() or {}
        for pid in psutil.pids():
            try:
                p = psutil.Process(pid)
                name = p.name() or ""
                try:
                    exe = p.exe() or ""
                except Exception:
                    exe = ""
                self._known_pids[pid] = (name, exe)
            except Exception:
                pass

    def _attach_dynamic_drive_watch(self, letter: str) -> None:
        if not self._observer or not self._file_handler or letter in self._dynamic_watches:
            return
        root = f"{letter}:\\"
        if os.path.isdir(root):
            try:
                w = self._observer.schedule(self._file_handler, root, recursive=True)
                self._dynamic_watches[letter] = w
                self.logger.info("Attached dynamic file-write watch on newly mounted drive %s", root)
            except Exception as exc:
                self.logger.debug("Could not attach watch to %s: %s", root, exc)

    def _detach_dynamic_drive_watch(self, letter: str) -> None:
        w = self._dynamic_watches.pop(letter, None)
        if w is not None and self._observer:
            try:
                self._observer.unschedule(w)
                self.logger.info("Detached dynamic file-write watch from ejected drive %s:\\", letter)
            except Exception:
                pass

    def _poll_processes_and_drives(self) -> None:
        if self._purge_pause_event.is_set():
            return
        now = time.time()
        day = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")

        # 1. USB & External Drive mount / eject audit (with dynamic write watcher)
        cur_drives = get_logical_drives_info()
        for letter, info in cur_drives.items():
            if info["type_id"] in _SKIP_DRIVE_IO_TYPES:
                continue
            prev = self._known_drives.get(letter)
            if prev is None or (not prev["ready"] and info["ready"]):
                summary = f"接入外置存储：{letter}:\\ [{info['label'] or '未命名卷'}]（{info['type_name']}，{info['total_gb']} GB）"
                self.db.insert_event(
                    ts=now, day=day, category="usb", event_type="USB_MOUNT",
                    summary=summary, detail=str(info), severity="alert"
                )
                self.request_frame("usb")
                self._attach_dynamic_drive_watch(letter)
                self.camera.capture_async(
                    "usb_plug",
                    f"接入外置磁盘 {letter}:\\ [{info['label'] or '未命名卷'}]",
                    delay_sec=0.3,
                )
        for letter, prev in self._known_drives.items():
            if prev.get("type_id") in _SKIP_DRIVE_IO_TYPES:
                continue
            cur = cur_drives.get(letter)
            if cur is None or (prev["ready"] and not cur["ready"]):
                summary = f"移除外置存储：{letter}:\\ [{prev['label'] or '未命名卷'}]"
                self.db.insert_event(
                    ts=now, day=day, category="usb", event_type="USB_EJECT",
                    summary=summary, detail=str(prev), severity="warn"
                )
                self.request_frame("usb")
                self._detach_dynamic_drive_watch(letter)
        self._known_drives = cur_drives

        # 1b. PnP USB / MTP Phone plug / unplug audit (skip diff if PnP query transiently failed)
        cur_usb = list_present_usb_wpd_devices()
        if cur_usb is not None:
            for dev_id, fname in cur_usb.items():
                if dev_id not in self._known_usb_devices:
                    tag = "便携设备 (MTP)" if dev_id.upper().startswith("SWD\\WPDBUSENUM\\") else "USB 设备"
                    self.db.insert_event(
                        ts=now, day=day, category="usb", event_type="USB_DEVICE_PLUG",
                        summary=f"接入{tag}：{fname}",
                        detail=dev_id,
                        severity="alert",
                    )
                    self.request_frame("usb")
                    self.camera.capture_async(
                        "usb_plug",
                        f"接入{tag}：{fname}",
                        delay_sec=0.3,
                    )
            for dev_id, fname in self._known_usb_devices.items():
                if dev_id not in cur_usb:
                    tag = "便携设备 (MTP)" if dev_id.upper().startswith("SWD\\WPDBUSENUM\\") else "USB 设备"
                    self.db.insert_event(
                        ts=now, day=day, category="usb", event_type="USB_DEVICE_UNPLUG",
                        summary=f"移除{tag}：{fname}",
                        detail=dev_id,
                        severity="warn",
                    )
            self._known_usb_devices = cur_usb

        # 2. PID-diff process start audit (only query name/exe for newly spawned PIDs)
        cur_pid_set: Set[int] = set(psutil.pids())
        known_pid_set: Set[int] = set(self._known_pids.keys())
        new_pids = cur_pid_set - known_pid_set
        exited_pids = known_pid_set - cur_pid_set

        for pid in exited_pids:
            self._known_pids.pop(pid, None)
            self._pid_cache.pop(pid, None)

        for pid in new_pids:
            try:
                p = psutil.Process(pid)
                name = p.name() or ""
                try:
                    exe = p.exe() or ""
                except Exception:
                    exe = ""
            except Exception:
                continue
            self._known_pids[pid] = (name, exe)
            low = name.lower()
            if not low or low in NOISY_PROCESSES:
                continue
            last_start = self._recent_proc_starts.get(low, 0.0)
            if now - last_start < 5.0:
                continue
            self._recent_proc_starts[low] = now
            sev = "warn" if low in SUSPICIOUS_PROC_NAMES else "info"
            self.db.insert_event(
                ts=now, day=day, category="process", event_type="PROC_START",
                summary=f"启动程序：{name}",
                detail=f"PID={pid} | Path={exe}",
                severity=sev,
            )

        # Prune expired _recent_proc_starts entries (> 60s)
        if len(self._recent_proc_starts) > 64:
            cutoff = now - 60.0
            self._recent_proc_starts = {
                k: v for k, v in self._recent_proc_starts.items() if v >= cutoff
            }

    def _start_file_watcher(self) -> None:
        handler = FolderAuditHandler(self.db, self.request_frame)
        self._file_handler = handler
        obs = Observer()
        scheduled = 0
        for p in config.WATCH_PATHS:
            if os.path.isdir(p):
                try:
                    obs.schedule(handler, p, recursive=True)
                    scheduled += 1
                except Exception as exc:
                    self.logger.warning("Failed watching %s: %s", p, exc)
        if scheduled > 0:
            recent_dir = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Recent")
            if recent_dir and os.path.isdir(recent_dir):
                try:
                    obs.schedule(RecentOpenHandler(self.db, self.request_frame), recent_dir, recursive=False)
                    self.logger.info("Watching Windows Recent folder for read-only file opens: %s", recent_dir)
                except Exception as exc:
                    self.logger.warning("Failed watching Recent folder: %s", exc)
            obs.daemon = True
            obs.start()
            self._observer = obs
            self.logger.info("Watching %d personal directories for file changes.", scheduled)

    def purge_all_data(self) -> dict:
        """Pause capture/workers, wipe all stored frames/camera/DB records & mirror log, then resume."""
        self._purge_pause_event.set()
        try:
            with self._capture_lock, self.camera._lock:
                data_dir = Path(config.DATA_DIR)
                frames_dir = Path(config.FRAMES_DIR)
                camera_dir = Path(config.CAMERA_DIR)

                before_bytes = 0
                try:
                    before_bytes = compute_dir_size_bytes(data_dir)
                except Exception:
                    pass

                with self._span_lock:
                    self._active_span_id = None
                    self._active_span_key = None
                    self._last_thumb = None
                    self._last_frame_ts = 0.0

                removed_frame_files = 0
                removed_camera_files = 0
                failed_files: list[str] = []
                for target_dir, is_cam in ((frames_dir, False), (camera_dir, True)):
                    if not target_dir.exists():
                        continue
                    for root, dirs, files in os.walk(target_dir, topdown=False):
                        for fn in files:
                            fp = Path(root) / fn
                            try:
                                fp.unlink()
                            except OSError:
                                pass
                            if fp.exists():
                                failed_files.append(str(fp))
                            else:
                                if is_cam:
                                    removed_camera_files += 1
                                else:
                                    removed_frame_files += 1
                        for dn in dirs:
                            dp = Path(root) / dn
                            try:
                                dp.rmdir()
                            except OSError:
                                pass

                db_counts = self.db.purge_all_tables()
                self._quota_checked_at = 0.0
                self._quota_paused = False
                self.db.set_meta("quota_paused", "0")
                self.db.set_meta("quota_status_msg", "")

                after_bytes = 0
                try:
                    after_bytes = compute_dir_size_bytes(data_dir)
                    self.db.set_meta("total_bytes", str(after_bytes))
                except Exception:
                    pass

                vacuum_ok = bool(db_counts.get("vacuum_ok", False))
                mirror_cleared = bool(db_counts.get("mirror_cleared", True))
                all_ok = (len(failed_files) == 0) and mirror_cleared

                self.logger.info(
                    "User-authorized full data purge completed: ok=%s frames=%d camera=%d failed=%d db=%s freed_mb=%.2f",
                    all_ok,
                    removed_frame_files,
                    removed_camera_files,
                    len(failed_files),
                    db_counts,
                    max(0, before_bytes - after_bytes) / (1024 * 1024),
                )
                return {
                    "ok": all_ok,
                    "removed_frame_files": removed_frame_files,
                    "removed_camera_files": removed_camera_files,
                    "failed_file_count": len(failed_files),
                    "failed_files": failed_files[:20],
                    "db_deleted": db_counts,
                    "vacuum_ok": vacuum_ok,
                    "mirror_cleared": mirror_cleared,
                    "freed_mb": round(max(0, before_bytes - after_bytes) / (1024 * 1024), 2),
                    "remaining_mb": round(after_bytes / (1024 * 1024), 2),
                }
        finally:
            self._purge_pause_event.clear()

    def _handle_ipc_command(self, req: Dict[str, Any]) -> Dict[str, Any]:
        cmd = str(req.get("cmd") or "").strip().lower()
        if cmd == "ping":
            rss_mb = 0.0
            cpu_pct = 0.0
            try:
                rss_mb = round(self._self_proc.memory_info().rss / (1024 * 1024), 1)
                cpu_pct = round(self._self_proc.cpu_percent(interval=None), 1)
            except Exception:
                pass
            return {"ok": True, "pid": os.getpid(), "rss_mb": rss_mb, "cpu_pct": cpu_pct}

        if cmd == "camera_test":
            ok, msg, photo = self.camera.capture_sync(
                trigger="manual_test",
                summary="手动测试抓拍",
                manual=True,
            )
            return {"ok": ok, "message": msg, "photo": photo}

        if cmd == "camera_trigger":
            trigger = str(req.get("trigger") or "pin_fuse")
            summary = str(req.get("summary") or "")
            urgent = bool(req.get("urgent", True))
            self.camera.capture_async(trigger=trigger, summary=summary, urgent=urgent)
            return {"ok": True}

        if cmd == "camera_reload":
            self.camera.invalidate_settings_cache()
            return {"ok": True}

        if cmd == "privacy_reload":
            self._privacy_loaded_at = 0.0
            self._get_privacy_settings(force_reload=True)
            return {"ok": True}

        if cmd == "retention_reload":
            self._quota_checked_at = 0.0
            res = enforce_retention(self.db)
            self._quota_paused = bool(res.get("quota_paused", False))
            return {"ok": True, "result": res}

        if cmd == "vault_reload":
            self._vault_pub = load_public_key()
            cam_ok = self.camera.reload_vault_key()
            return {"ok": True, "vault_loaded": self._vault_pub is not None and cam_ok}

        if cmd == "log_event":
            now = float(req.get("ts") or time.time())
            day = str(req.get("day") or datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d"))
            category = str(req.get("category") or "security")
            event_type = str(req.get("event_type") or "GUI_EVENT")
            severity = str(req.get("severity") or "info")
            summary = str(req.get("summary") or "")
            detail = str(req.get("detail") or "")
            row_id = self.db.insert_event(
                ts=now,
                day=day,
                category=category,
                event_type=event_type,
                summary=summary,
                detail=detail,
                severity=severity,
            )
            return {"ok": True, "id": row_id}

        if cmd == "prune_now":
            res = enforce_retention(self.db)
            return {"ok": True, "result": res}

        if cmd == "purge_all":
            res = self.purge_all_data()
            return {"ok": True, "result": res}

        if cmd == "trigger_frame":
            reason = str(req.get("reason") or "manual")
            self.request_frame(reason)
            return {"ok": True}

        if cmd == "shutdown":
            self.stop_event.set()
            return {"ok": True}

        return {"ok": False, "error": f"Unknown command: {cmd}"}

    def run(self) -> None:
        set_low_priority_and_dpi()
        data_dir = Path(config.DATA_DIR)
        frames_dir = Path(config.FRAMES_DIR)
        camera_dir = Path(config.CAMERA_DIR)

        harden_private_dir(data_dir, hidden_system=False)
        frames_dir.mkdir(parents=True, exist_ok=True)
        camera_dir.mkdir(parents=True, exist_ok=True)

        # Single-instance Windows Mutex
        mutex = ctypes.windll.kernel32.CreateMutexW(None, False, str(config.MUTEX_NAME))
        if ctypes.windll.kernel32.GetLastError() == 183:
            self.logger.info("Another PCActivityAudit daemon instance is already running. Exiting.")
            if mutex:
                ctypes.windll.kernel32.CloseHandle(mutex)
            return

        # R01 fix: strictly honor user's explicit stop preference (prevents 5-min Scheduled Task or reboot resurrection)
        if self.db.get_meta("recording_enabled", "1") == "0":
            self.logger.info("Recording is disabled by user preference (recording_enabled=0). Exiting cleanly.")
            try:
                self.db.set_meta("clean_shutdown", "1")
            except Exception:
                pass
            self.db.close()
            if mutex:
                ctypes.windll.kernel32.CloseHandle(mutex)
            return

        # Write vault ownership marker so /PURGEVAULT uninstall can verify managed directory ownership (5.4)
        try:
            import json as _json
            marker_path = data_dir / config.VAULT_MARKER_FILENAME
            if not marker_path.is_file():
                atomic_write_text(
                    marker_path,
                    _json.dumps({"app": "PCActivityAudit", "marker": "managed_vault", "schema": 3}, ensure_ascii=False),
                )
        except Exception:
            pass

        atomic_write_text(config.PID_FILE, str(os.getpid()))
        now = time.time()
        day = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")

        prev_start = self.db.get_meta("daemon_start_ts", "")
        prev_clean = self.db.get_meta("clean_shutdown", "1")
        if prev_start and prev_clean != "1":
            self.db.insert_event(
                ts=now, day=day, category="security", event_type="DAEMON_UNEXPECTED_STOP",
                summary="警告：上次后台审计服务异常中断，现已自动恢复运行",
                detail=f"PreviousStartTs={prev_start} | NewPID={os.getpid()}",
                severity="alert",
            )
        self.db.set_meta("clean_shutdown", "0")

        self.db.insert_event(
            ts=now, day=day, category="system", event_type="SERVICE_START",
            summary="PC Activity Audit 后台审计服务已启动",
            detail=f"PID={os.getpid()} | DataDir={data_dir}",
            severity="info",
        )
        self.db.set_meta("daemon_pid", str(os.getpid()))
        self.db.set_meta("daemon_start_ts", str(now))

        self._init_process_and_drive_baseline()
        self._start_file_watcher()
        self._win_hook = WinEventTracker(
            on_folder_opened=self._on_folder_opened,
            on_instant_window=self._on_instant_window,
            on_power_resume=self._on_power_resume,
        )
        self._win_hook.start()

        self._pipe_server = ControlPipeServer(
            self._handle_ipc_command,
            pipe_name=str(config.PIPE_NAME),
        )
        self._pipe_server.start()

        def maintenance_worker():
            last_ev_sync = 0.0
            last_prune = 0.0
            while not self.stop_event.is_set():
                t = time.time()
                if not self._purge_pause_event.is_set():
                    if t - last_prune >= config.PRUNE_INTERVAL_SEC:
                        try:
                            enforce_retention(self.db)
                        except Exception as exc:
                            self.logger.error("Retention check failed: %s", exc)
                        last_prune = t
                    if t - last_ev_sync >= 900.0:
                        try:
                            sync_windows_events(self.db)
                        except Exception as exc:
                            self.logger.error("Windows event sync failed: %s", exc)
                        last_ev_sync = t
                self.stop_event.wait(10.0)

        maint_thread = threading.Thread(target=maintenance_worker, name="audit-maint", daemon=True)
        maint_thread.start()

        def proc_usb_worker():
            while not self.stop_event.is_set():
                if not self._purge_pause_event.is_set():
                    try:
                        self._poll_processes_and_drives()
                    except Exception as exc:
                        self.logger.error("Process/USB poll error: %s", exc)
                self.stop_event.wait(config.PROCESS_USB_POLL_SEC)

        pu_thread = threading.Thread(target=proc_usb_worker, name="audit-procusb", daemon=True)
        pu_thread.start()

        self.logger.info("PC Activity Audit daemon running (PID=%d).", os.getpid())
        try:
            while not self.stop_event.is_set():
                t0 = time.monotonic()
                try:
                    self._poll_window_and_state()
                except Exception as exc:
                    self.logger.error("Window/frame poll error: %s", exc)
                sleep_for = max(0.2, config.WINDOW_POLL_SEC - (time.monotonic() - t0))
                self.stop_event.wait(sleep_for)
        finally:
            self._shutdown()
            if mutex:
                ctypes.windll.kernel32.CloseHandle(mutex)

    def _shutdown(self) -> None:
        now = time.time()
        day = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")
        if self._pipe_server:
            try:
                self._pipe_server.stop()
            except Exception:
                pass
        if self._active_span_id is not None:
            try:
                self.db.extend_window_span(self._active_span_id, now)
            except Exception:
                pass
        if self._win_hook:
            try:
                self._win_hook.stop()
            except Exception:
                pass
        if self._observer:
            try:
                self._observer.stop()
                self._observer.join(timeout=3)
            except Exception:
                pass
        try:
            self.db.set_meta("clean_shutdown", "1")
            self.db.insert_event(
                ts=now, day=day, category="system", event_type="SERVICE_STOP",
                summary="PC Activity Audit 后台审计服务已正常停止", detail=f"PID={os.getpid()}", severity="info"
            )
        except Exception:
            pass
        try:
            pid_file = Path(config.PID_FILE)
            if pid_file.exists():
                pid_file.unlink()
        except Exception:
            pass
        self.db.close()
        self.logger.info("PC Activity Audit daemon stopped cleanly.")


AuditCollector = ActivityAuditDaemon


def main() -> None:
    daemon = ActivityAuditDaemon()

    def handle_sig(signum, frame):
        daemon.stop_event.set()

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)
    daemon.run()


if __name__ == "__main__":
    main()
