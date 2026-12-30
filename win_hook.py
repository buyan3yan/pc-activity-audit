"""Event-driven (0% idle CPU) Windows millisecond folder & window-switch tracker.

Uses Win32 SetWinEventHook (EVENT_SYSTEM_FOREGROUND + EVENT_OBJECT_NAMECHANGE)
with a decoupled COM worker thread querying Shell.Application to capture EVERY
File Explorer folder navigation with exact full filesystem paths, plus
sub-second foreground/title switches.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import logging
import os
import queue
import threading
import time
from typing import Callable, Dict, Optional, Tuple

import pythoncom
import win32com.client
import win32gui

logger = logging.getLogger("audit.winhook")

EVENT_SYSTEM_FOREGROUND = 0x0003
EVENT_OBJECT_NAMECHANGE = 0x800C
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002
OBJID_WINDOW = 0
WM_QUIT = 0x0012
WM_POWERBROADCAST = 0x0218
PBT_APMSUSPEND = 0x0004
PBT_APMRESUMESUSPEND = 0x0007
PBT_APMRESUMEAUTOMATIC = 0x0012
HWND_MESSAGE = -3

WINEVENTPROC = ctypes.WINFUNCTYPE(
    None,
    wintypes.HANDLE,  # hWinEventHook
    wintypes.DWORD,   # event
    wintypes.HWND,    # hwnd
    wintypes.LONG,    # idObject
    wintypes.LONG,    # idChild
    wintypes.DWORD,   # dwEventThread
    wintypes.DWORD,   # dwmsEventTime
)


def _get_class_name(hwnd: int) -> str:
    try:
        return win32gui.GetClassName(hwnd) or ""
    except Exception:
        return ""


def _get_window_text(hwnd: int) -> str:
    try:
        return (win32gui.GetWindowText(hwnd) or "").strip()
    except Exception:
        return ""


class WinEventTracker:
    """Captures millisecond Explorer folder opens & sub-second foreground/title switches."""

    def __init__(
        self,
        on_folder_opened: Callable[[float, str, str], None],
        on_instant_window: Callable[[float, int, str], None],
        on_power_resume: Optional[Callable[[float, str], None]] = None,
    ):
        self.on_folder_opened = on_folder_opened
        self.on_instant_window = on_instant_window
        self.on_power_resume = on_power_resume
        self._queue: "queue.Queue[Optional[Tuple[float, int, int, str, str]]]" = queue.Queue(maxsize=2048)
        self._stop_event = threading.Event()
        self._hook_tid: Optional[int] = None
        self._hook_thread: Optional[threading.Thread] = None
        self._worker_thread: Optional[threading.Thread] = None
        self._callback_ref = None  # Keep ctypes callback alive!
        self._pwr_hwnd: Optional[int] = None
        self._last_suspend_ts: float = 0.0
        self._last_resume_emit_ts: float = 0.0

        self._last_explorer_path_by_hwnd: Dict[int, str] = {}
        self._last_folder_logged: Tuple[str, float] = ("", 0.0)
        self._last_win_sig: Tuple[int, str] = (0, "")
        self._last_hwnd_prune: float = 0.0

    def start(self) -> None:
        self._worker_thread = threading.Thread(target=self._consumer_loop, name="audit-hook-worker", daemon=True)
        self._worker_thread.start()
        self._hook_thread = threading.Thread(target=self._hook_pump_loop, name="audit-hook-pump", daemon=True)
        self._hook_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._hook_tid:
            try:
                ctypes.windll.user32.PostThreadMessageW(self._hook_tid, WM_QUIT, 0, 0)
            except Exception:
                pass
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        if self._hook_thread:
            self._hook_thread.join(timeout=2.0)
        if self._worker_thread:
            self._worker_thread.join(timeout=2.0)

    def _prune_closed_hwnds(self, now_mono: float) -> None:
        if len(self._last_explorer_path_by_hwnd) < 16 and (now_mono - self._last_hwnd_prune) < 60.0:
            return
        self._last_hwnd_prune = now_mono
        stale = []
        for hwnd in list(self._last_explorer_path_by_hwnd.keys()):
            try:
                if not win32gui.IsWindow(hwnd):
                    stale.append(hwnd)
            except Exception:
                stale.append(hwnd)
        for hwnd in stale:
            self._last_explorer_path_by_hwnd.pop(hwnd, None)

    def _hook_pump_loop(self) -> None:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        self._hook_tid = kernel32.GetCurrentThreadId()

        user32.SetWinEventHook.restype = wintypes.HANDLE
        user32.SetWinEventHook.argtypes = [
            wintypes.DWORD, wintypes.DWORD, wintypes.HMODULE, WINEVENTPROC,
            wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ]

        def _cb(h_hook, event_id, hwnd, id_obj, id_child, dw_thread, dw_time):
            if not hwnd or id_obj != OBJID_WINDOW or id_child != 0:
                return
            try:
                cls = _get_class_name(hwnd)
                is_explorer = (cls == "CabinetWClass")
                if not is_explorer:
                    fg = user32.GetForegroundWindow()
                    if hwnd != fg:
                        return
                title = _get_window_text(hwnd)
                if not title and not is_explorer:
                    return
                self._queue.put_nowait((time.time(), int(event_id), int(hwnd), cls, title[:300]))
            except Exception:
                pass

        self._callback_ref = WINEVENTPROC(_cb)
        flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS
        h1 = user32.SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, 0, self._callback_ref, 0, 0, flags)
        h2 = user32.SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE, 0, self._callback_ref, 0, 0, flags)
        logger.info("WinEventHook installed (foreground=%s, namechange=%s)", bool(h1), bool(h2))

        # Lightweight message-only window to catch WM_POWERBROADCAST (S0ix Modern Standby & S3 wake)
        pwr_hwnd = None
        wnd_cls_atom = None
        if self.on_power_resume is not None:
            try:
                import win32api
                import win32con

                def _wnd_proc(hwnd, msg_id, wparam, lparam):
                    if msg_id == WM_POWERBROADCAST:
                        now = time.time()
                        if wparam == PBT_APMSUSPEND:
                            self._last_suspend_ts = now
                        elif wparam in (PBT_APMRESUMESUSPEND, PBT_APMRESUMEAUTOMATIC):
                            if now - self._last_resume_emit_ts >= 5.0:
                                self._last_resume_emit_ts = now
                                slept = max(0, int(now - self._last_suspend_ts)) if self._last_suspend_ts > 0 else 0
                                reason = "modern_or_sleep_resume" if wparam == PBT_APMRESUMESUSPEND else "auto_resume"
                                try:
                                    self.on_power_resume(now, f"{reason}:{slept}")
                                except Exception:
                                    pass
                        return 1
                    return win32gui.DefWindowProc(hwnd, msg_id, wparam, lparam)

                wc = win32gui.WNDCLASS()
                wc.lpfnWndProc = _wnd_proc
                wc.lpszClassName = f"PCActivityAuditPwrWnd_{self._hook_tid}"
                wc.hInstance = win32api.GetModuleHandle(None)
                wnd_cls_atom = win32gui.RegisterClass(wc)
                pwr_hwnd = win32gui.CreateWindow(
                    wnd_cls_atom, "", 0, 0, 0, 0, 0, HWND_MESSAGE, 0, wc.hInstance, None
                )
                self._pwr_hwnd = pwr_hwnd
            except Exception as exc:
                logger.debug("Power broadcast window creation skipped: %s", exc)

        msg = wintypes.MSG()
        while not self._stop_event.is_set():
            ret = user32.GetMessageW(ctypes.byref(msg), 0, 0, 0)
            if ret <= 0:
                break
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        if pwr_hwnd:
            try:
                win32gui.DestroyWindow(pwr_hwnd)
            except Exception:
                pass
            self._pwr_hwnd = None
        if wnd_cls_atom:
            try:
                import win32api
                win32gui.UnregisterClass(wnd_cls_atom, win32api.GetModuleHandle(None))
            except Exception:
                pass
        if h1:
            user32.UnhookWinEvent(h1)
        if h2:
            user32.UnhookWinEvent(h2)
        logger.info("WinEventHook cleanly uninstalled.")

    def _resolve_explorer_path(self, shell, hwnd: int, title: str) -> str:
        """Query Shell.Application for exact active folder path of an Explorer window/tab."""
        try:
            wins = shell.Windows()
            matches = []
            for w in wins:
                try:
                    if int(w.HWND) != hwnd:
                        continue
                    loc_name = ""
                    try:
                        loc_name = str(w.LocationName or "").strip()
                    except Exception:
                        pass
                    path = ""
                    try:
                        path = str(w.Document.Folder.Self.Path or "").strip()
                    except Exception:
                        pass
                    if not path:
                        try:
                            url = str(w.LocationURL or "").strip()
                            if url.startswith("file:///"):
                                from urllib.parse import unquote
                                path = unquote(url[8:]).replace("/", "\\")
                        except Exception:
                            pass
                    if path or loc_name:
                        matches.append((loc_name, path))
                except Exception:
                    continue

            if not matches:
                return ""
            if len(matches) == 1:
                return matches[0][1] or matches[0][0]

            # Windows 11 tabbed Explorer: match tab whose name appears in window title
            clean_title = title.replace(" - 文件资源管理器", "").replace(" - File Explorer", "").strip()
            for loc_name, path in matches:
                base = os.path.basename(path.rstrip("\\/")) if path else ""
                if clean_title and (clean_title == loc_name or clean_title == base or (loc_name and loc_name in clean_title)):
                    return path or loc_name
            prev = self._last_explorer_path_by_hwnd.get(hwnd, "")
            for _, path in matches:
                if path and path != prev:
                    return path
            return matches[-1][1] or matches[-1][0]
        except Exception:
            return ""

    def _consumer_loop(self) -> None:
        pythoncom.CoInitialize()
        shell = None
        try:
            shell = win32com.client.Dispatch("Shell.Application")
        except Exception as exc:
            logger.warning("Shell.Application COM init failed: %s", exc)

        try:
            while not self._stop_event.is_set():
                try:
                    item = self._queue.get(timeout=0.5)
                except queue.Empty:
                    self._prune_closed_hwnds(time.monotonic())
                    continue
                if item is None:
                    break
                ts, event_id, hwnd, cls, title = item
                self._prune_closed_hwnds(time.monotonic())

                if cls == "CabinetWClass":
                    clean_title = title.replace(" - 文件资源管理器", "").replace(" - File Explorer", "").strip()
                    if not clean_title or clean_title in ("文件资源管理器", "File Explorer"):
                        continue
                    path = ""
                    if shell is not None:
                        path = self._resolve_explorer_path(shell, hwnd, title)
                        if not path:
                            time.sleep(0.03)
                            path = self._resolve_explorer_path(shell, hwnd, title)
                    resolved = path or clean_title
                    if not resolved:
                        continue

                    prev_for_hwnd = self._last_explorer_path_by_hwnd.get(hwnd, "")
                    if resolved != prev_for_hwnd:
                        self._last_explorer_path_by_hwnd[hwnd] = resolved
                        last_p, last_t = self._last_folder_logged
                        if not (resolved == last_p and (ts - last_t) < 0.4):
                            self._last_folder_logged = (resolved, ts)
                            folder_name = os.path.basename(resolved.rstrip("\\/")) or resolved
                            try:
                                self.on_folder_opened(ts, folder_name, resolved)
                            except Exception as exc:
                                logger.debug("on_folder_opened error: %s", exc)

                sig = (hwnd, title)
                if title and sig != self._last_win_sig:
                    self._last_win_sig = sig
                    try:
                        self.on_instant_window(ts, hwnd, title)
                    except Exception as exc:
                        logger.debug("on_instant_window error: %s", exc)
        finally:
            pythoncom.CoUninitialize()
