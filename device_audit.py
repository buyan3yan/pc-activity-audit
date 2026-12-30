"""Hardware USB/MTP phone monitor, CF_HDROP file-copy monitor, and anti-tamper mirror log."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import datetime
import json
import logging
from pathlib import Path
import threading
import time
from typing import Dict, List, Optional, Tuple
import winreg

import win32clipboard
import win32con

import config
from security_acl import atomic_write_text, harden_private_dir, harden_private_file

logger = logging.getLogger("audit.devices")

# Prefixes capturing USB devices, USB mass storage, and MTP/PTP mobile phones (WPD)
USB_WPD_PREFIXES = ("USB\\", "USBSTOR\\", "SWD\\WPDBUSENUM\\")
USB_IGNORE_KEYWORDS = ("ROOT_HUB", "USB\\VID_0000")


_FRIENDLY_NAME_CACHE: Dict[str, str] = {}
_FRIENDLY_NAME_LOCK = threading.Lock()


def _lookup_device_friendly_name(dev_id: str) -> str:
    """Read human-friendly device name from HKLM\\SYSTEM\\CurrentControlSet\\Enum (cached)."""
    with _FRIENDLY_NAME_LOCK:
        cached = _FRIENDLY_NAME_CACHE.get(dev_id)
        if cached is not None:
            return cached
    key_path = f"SYSTEM\\CurrentControlSet\\Enum\\{dev_id}"
    found = dev_id
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as k:
            for field in ("FriendlyName", "DeviceDesc"):
                try:
                    val, _ = winreg.QueryValueEx(k, field)
                    if val:
                        s = str(val).strip()
                        if ";" in s:
                            s = s.rsplit(";", 1)[-1].strip()
                        if s:
                            found = s
                            break
                except OSError:
                    continue
    except OSError:
        pass
    with _FRIENDLY_NAME_LOCK:
        if len(_FRIENDLY_NAME_CACHE) > 512:
            _FRIENDLY_NAME_CACHE.clear()
        _FRIENDLY_NAME_CACHE[dev_id] = found
    return found


def list_present_usb_wpd_devices() -> Optional[Dict[str, str]]:
    """Return {device_instance_id: friendly_name} for present USB & MTP/WPD devices, or None on API failure."""
    try:
        cfg = ctypes.windll.cfgmgr32
        size = wintypes.ULONG(0)
        # CM_GETIDLIST_FILTER_PRESENT = 0x100
        if cfg.CM_Get_Device_ID_List_SizeW(ctypes.byref(size), None, 0x100) != 0:
            return None
        if size.value <= 1:
            return {}
        buf = ctypes.create_unicode_buffer(size.value)
        if cfg.CM_Get_Device_ID_ListW(None, buf, size.value, 0x100) != 0:
            return None
    except Exception:
        return None
    raw = ctypes.wstring_at(buf, size.value)
    devices: Dict[str, str] = {}
    for dev_id in raw.split("\x00"):
        if not dev_id:
            continue
        up = dev_id.upper()
        if not up.startswith(USB_WPD_PREFIXES):
            continue
        if any(ig in up for ig in USB_IGNORE_KEYWORDS):
            continue
        if "&MI_" in up and "&MI_00" not in up and not up.startswith("SWD\\WPDBUSENUM\\"):
            continue
        devices[dev_id] = _lookup_device_friendly_name(dev_id)
    return devices


class ClipboardFileCopyMonitor:
    """Strictly monitors CF_HDROP (copied file paths via Ctrl+C) — never reads text or passwords."""

    def __init__(self):
        self._last_seq: int = self._get_seq()
        self._last_sig: Tuple[str, ...] = ()
        self._last_ts: float = 0.0

    @staticmethod
    def _get_seq() -> int:
        try:
            return int(ctypes.windll.user32.GetClipboardSequenceNumber())
        except Exception:
            return 0

    def poll(self) -> List[str]:
        """Returns list of copied file paths if a new file-copy occurred, else []."""
        seq = self._get_seq()
        if seq == self._last_seq:
            return []

        # Only inspect CF_HDROP availability; never inspect text clipboard formats.
        try:
            if not win32clipboard.IsClipboardFormatAvailable(win32con.CF_HDROP):
                self._last_seq = seq
                return []
        except Exception:
            return []

        paths: List[str] = []
        opened = False
        try:
            win32clipboard.OpenClipboard()
            opened = True
            self._last_seq = seq
            if win32clipboard.IsClipboardFormatAvailable(win32con.CF_HDROP):
                data = win32clipboard.GetClipboardData(win32con.CF_HDROP)
                if data:
                    paths = [str(p) for p in data if p]
        except Exception:
            return []
        finally:
            if opened:
                try:
                    win32clipboard.CloseClipboard()
                except Exception:
                    pass

        if not paths:
            return []
        sig = tuple(sorted(paths))
        now = time.time()
        if sig == self._last_sig and (now - self._last_ts) < 5.0:
            return []
        self._last_sig = sig
        self._last_ts = now
        return paths


class MirrorEvidenceLog:
    """Lightweight secondary high-severity text log outside the main vault directory."""

    def __init__(self, mirror_path: Optional[Path] = None):
        self.mirror_path = Path(mirror_path) if mirror_path is not None else Path(config.MIRROR_LOG_PATH)
        self._lock = threading.Lock()
        self._hardened = False
        try:
            harden_private_dir(self.mirror_path.parent, hidden_system=False)
            if self.mirror_path.is_file():
                harden_private_file(self.mirror_path, hidden=True)
                self._hardened = True
        except Exception:
            pass

    def append(self, ts: float, event_type: str, severity: str, summary: str, detail: str = "") -> None:
        if severity not in ("warn", "alert"):
            return
        dt_str = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        rec = {
            "ts": round(ts, 3),
            "time": dt_str,
            "type": event_type,
            "sev": severity,
            "summary": summary,
            "detail": detail[:400],
        }
        line = json.dumps(rec, ensure_ascii=False) + "\n"
        with self._lock:
            try:
                self.mirror_path.parent.mkdir(parents=True, exist_ok=True)
                created = not self.mirror_path.exists()
                with open(self.mirror_path, "a", encoding="utf-8") as f:
                    f.write(line)
                if created or not self._hardened:
                    harden_private_file(self.mirror_path, hidden=True)
                    self._hardened = True
            except Exception as exc:
                logger.debug("Mirror log append skipped: %s", exc)

    def prune_older_than(self, cutoff_ts: float) -> None:
        with self._lock:
            if not self.mirror_path.is_file():
                return
            try:
                kept: List[str] = []
                with open(self.mirror_path, "r", encoding="utf-8") as f:
                    for line in f:
                        try:
                            obj = json.loads(line)
                            if float(obj.get("ts", 0)) >= cutoff_ts:
                                kept.append(line)
                        except Exception:
                            continue
                atomic_write_text(self.mirror_path, "".join(kept[-5000:]))
                harden_private_file(self.mirror_path, hidden=True)
            except Exception:
                pass

    def clear(self) -> bool:
        with self._lock:
            try:
                if self.mirror_path.is_file():
                    atomic_write_text(self.mirror_path, "")
                    harden_private_file(self.mirror_path, hidden=True)
                return (not self.mirror_path.is_file()) or (self.mirror_path.stat().st_size == 0)
            except Exception:
                return False
