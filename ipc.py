"""Local-only Windows Named Pipe IPC (DACL-hardened to current user + SYSTEM)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import logging
import threading
import time
from typing import Any, Callable, Dict, Optional

import ntsecuritycon
import pywintypes
import win32api
import win32con
import win32event
import win32file
import win32pipe
import win32security

import config

logger = logging.getLogger("audit.ipc")

MAX_FRAME_BYTES = 65536
DEFAULT_TIMEOUT_MS = 5000
MAX_WORKERS = 8

ERROR_FILE_NOT_FOUND = 2
ERROR_BROKEN_PIPE = 109
ERROR_MORE_DATA = 234
ERROR_PIPE_BUSY = 231
ERROR_NO_DATA = 232
ERROR_PIPE_CONNECTED = 535
ERROR_IO_PENDING = 997


class PipeUnavailableError(OSError):
    """Raised when the collector Named Pipe server is offline or unreachable."""


class FrameTooLargeError(ValueError):
    """Raised when an incoming IPC frame exceeds MAX_FRAME_BYTES (64 KB)."""


def _build_pipe_security_attributes() -> win32security.SECURITY_ATTRIBUTES:
    """Restrict Named Pipe DACL strictly to the current user SID and NT AUTHORITY\\SYSTEM."""
    tok = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_QUERY,
    )
    try:
        user_sid = win32security.GetTokenInformation(tok, win32security.TokenUser)[0]
    finally:
        win32api.CloseHandle(tok)

    sys_sid = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid, None)
    dacl = win32security.ACL()
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, user_sid)
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, ntsecuritycon.FILE_ALL_ACCESS, sys_sid)

    sd = win32security.SECURITY_DESCRIPTOR()
    sd.SetSecurityDescriptorDacl(1, dacl, 0)
    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


def _overlapped_read_line(handle, timeout_ms: int) -> bytes:
    """Read a newline-delimited UTF-8 JSON line (<= 64 KB) using overlapped I/O."""
    buf = bytearray()
    chunk_buf = win32file.AllocateReadBuffer(4096)
    deadline = time.monotonic() + (timeout_ms / 1000.0)

    while True:
        rem_ms = max(1, int((deadline - time.monotonic()) * 1000))
        ev = win32event.CreateEvent(None, True, False, None)
        try:
            ov = pywintypes.OVERLAPPED()
            ov.hEvent = ev
            try:
                hr, data = win32file.ReadFile(handle, chunk_buf, ov)
            except pywintypes.error as exc:
                if exc.winerror == ERROR_BROKEN_PIPE:
                    break
                raise
            if hr == ERROR_IO_PENDING:
                wait_rc = win32event.WaitForSingleObject(ev, rem_ms)
                if wait_rc != win32event.WAIT_OBJECT_0:
                    try:
                        win32file.CancelIo(handle)
                    except Exception:
                        pass
                    raise TimeoutError("Named pipe read timed out")
            try:
                n = win32file.GetOverlappedResult(handle, ov, False)
            except pywintypes.error as exc:
                if exc.winerror == ERROR_BROKEN_PIPE:
                    break
                if exc.winerror != ERROR_MORE_DATA:
                    raise
                n = len(data)
            if n <= 0:
                break
            chunk = bytes(data[:n])
            nl_idx = chunk.find(b"\n")
            if nl_idx >= 0:
                if len(buf) + nl_idx > MAX_FRAME_BYTES:
                    raise FrameTooLargeError("frame_too_large")
                buf.extend(chunk[:nl_idx])
                break
            buf.extend(chunk)
            if len(buf) > MAX_FRAME_BYTES:
                raise FrameTooLargeError("frame_too_large")
        finally:
            win32api.CloseHandle(ev)

    return bytes(buf)


def _overlapped_write_all(handle, payload: bytes, timeout_ms: int) -> None:
    """Write all bytes to an overlapped pipe handle within timeout_ms."""
    view = memoryview(payload)
    offset = 0
    deadline = time.monotonic() + (timeout_ms / 1000.0)

    while offset < len(payload):
        rem_ms = max(1, int((deadline - time.monotonic()) * 1000))
        ev = win32event.CreateEvent(None, True, False, None)
        try:
            ov = pywintypes.OVERLAPPED()
            ov.hEvent = ev
            hr, _ = win32file.WriteFile(handle, view[offset:], ov)
            if hr == ERROR_IO_PENDING:
                wait_rc = win32event.WaitForSingleObject(ev, rem_ms)
                if wait_rc != win32event.WAIT_OBJECT_0:
                    try:
                        win32file.CancelIo(handle)
                    except Exception:
                        pass
                    raise TimeoutError("Named pipe write timed out")
            written = win32file.GetOverlappedResult(handle, ov, False)
            if written <= 0:
                raise OSError("Short write on named pipe")
            offset += written
        finally:
            win32api.CloseHandle(ev)


class ControlPipeServer:
    """Multi-client local Named Pipe server for collector control commands."""

    def __init__(
        self,
        handler_fn: Callable[[Dict[str, Any]], Dict[str, Any]],
        pipe_name: Optional[str] = None,
        max_workers: int = MAX_WORKERS,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
    ):
        self.handler_fn = handler_fn
        self.pipe_name = pipe_name or str(config.PIPE_NAME)
        self.max_workers = max(1, int(max_workers))
        self.timeout_ms = max(500, int(timeout_ms))
        self._stop_event = threading.Event()
        self._win_stop_event = win32event.CreateEvent(None, True, False, None)
        self._executor: Optional[ThreadPoolExecutor] = None
        self._accept_thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._accept_thread is not None and self._accept_thread.is_alive():
            return
        self._stop_event.clear()
        win32event.ResetEvent(self._win_stop_event)
        sa = _build_pipe_security_attributes()
        initial_pipe = self._create_pipe_instance(sa)
        self._executor = ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="audit-ipc",
        )
        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            args=(sa, initial_pipe),
            name="audit-ipc-accept",
            daemon=True,
        )
        self._accept_thread.start()
        logger.info("Named Pipe IPC server listening on %s", self.pipe_name)

    def stop(self) -> None:
        self._stop_event.set()
        try:
            win32event.SetEvent(self._win_stop_event)
        except Exception:
            pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=3.0)
            self._accept_thread = None
        if self._executor is not None:
            self._executor.shutdown(wait=True, cancel_futures=False)
            self._executor = None
        try:
            win32api.CloseHandle(self._win_stop_event)
        except Exception:
            pass

    def _create_pipe_instance(self, sa: win32security.SECURITY_ATTRIBUTES):
        return win32pipe.CreateNamedPipe(
            self.pipe_name,
            win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED,
            win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            MAX_FRAME_BYTES,
            MAX_FRAME_BYTES,
            self.timeout_ms,
            sa,
        )

    def _accept_loop(self, sa: win32security.SECURITY_ATTRIBUTES, initial_pipe=None) -> None:
        h_pipe = initial_pipe
        while not self._stop_event.is_set():
            ev = None
            connected = False
            try:
                if h_pipe is None:
                    h_pipe = self._create_pipe_instance(sa)
                ev = win32event.CreateEvent(None, True, False, None)
                ov = pywintypes.OVERLAPPED()
                ov.hEvent = ev

                try:
                    rc = win32pipe.ConnectNamedPipe(h_pipe, ov)
                    if rc == 0 or rc == ERROR_PIPE_CONNECTED:
                        connected = True
                    elif rc == ERROR_IO_PENDING:
                        wait_rc = win32event.WaitForMultipleObjects(
                            [ev, self._win_stop_event],
                            False,
                            win32event.INFINITE,
                        )
                        if wait_rc == win32event.WAIT_OBJECT_0:
                            win32file.GetOverlappedResult(h_pipe, ov, False)
                            connected = True
                    elif rc == ERROR_NO_DATA:
                        connected = False
                    else:
                        logger.warning("ConnectNamedPipe returned unexpected code: %s", rc)
                except pywintypes.error as exc:
                    if exc.winerror == ERROR_PIPE_CONNECTED:
                        connected = True
                    elif exc.winerror == ERROR_IO_PENDING:
                        wait_rc = win32event.WaitForMultipleObjects(
                            [ev, self._win_stop_event],
                            False,
                            win32event.INFINITE,
                        )
                        if wait_rc == win32event.WAIT_OBJECT_0:
                            win32file.GetOverlappedResult(h_pipe, ov, False)
                            connected = True
                    elif exc.winerror == ERROR_NO_DATA:
                        connected = False
                    else:
                        raise
            except Exception as exc:
                if not self._stop_event.is_set():
                    logger.warning("Named pipe accept error: %s", exc)
                    time.sleep(0.05)
                connected = False
            finally:
                if ev is not None:
                    try:
                        win32api.CloseHandle(ev)
                    except Exception:
                        pass

            if not connected or self._stop_event.is_set():
                if h_pipe is not None:
                    try:
                        win32file.CancelIo(h_pipe)
                    except Exception:
                        pass
                    try:
                        win32file.CloseHandle(h_pipe)
                    except Exception:
                        pass
                    h_pipe = None
                continue

            # Pre-create next listening instance before dispatching current pipe so kernel never hits 0 instances
            next_pipe = None
            if not self._stop_event.is_set():
                try:
                    next_pipe = self._create_pipe_instance(sa)
                except Exception:
                    next_pipe = None

            if self._executor is not None:
                try:
                    self._executor.submit(self._handle_client, h_pipe)
                    h_pipe = next_pipe
                    continue
                except Exception:
                    pass
            if h_pipe is not None:
                try:
                    win32pipe.DisconnectNamedPipe(h_pipe)
                    win32file.CloseHandle(h_pipe)
                except Exception:
                    pass
            h_pipe = next_pipe

        if h_pipe is not None:
            try:
                win32file.CloseHandle(h_pipe)
            except Exception:
                pass

    def _handle_client(self, h_pipe) -> None:
        try:
            try:
                raw = _overlapped_read_line(h_pipe, self.timeout_ms)
            except FrameTooLargeError:
                err_bytes = b'{"ok": false, "error": "frame_too_large"}\n'
                try:
                    _overlapped_write_all(h_pipe, err_bytes, self.timeout_ms)
                    win32file.FlushFileBuffers(h_pipe)
                except Exception:
                    pass
                return
            if not raw:
                return
            try:
                req = json.loads(raw.decode("utf-8"))
                if not isinstance(req, dict):
                    resp = {"ok": False, "error": "Request must be a JSON object"}
                else:
                    resp = self.handler_fn(req)
                    if not isinstance(resp, dict):
                        resp = {"ok": True, "result": resp}
            except Exception as exc:
                resp = {"ok": False, "error": str(exc)}

            out_bytes = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
            if len(out_bytes) > MAX_FRAME_BYTES:
                out_bytes = (
                    json.dumps({"ok": False, "error": "Response exceeds 64 KB frame limit"}) + "\n"
                ).encode("utf-8")
            _overlapped_write_all(h_pipe, out_bytes, self.timeout_ms)
            try:
                win32file.FlushFileBuffers(h_pipe)
            except Exception:
                pass
        except Exception as exc:
            logger.debug("Named pipe client handling error: %s", exc)
        finally:
            try:
                win32pipe.DisconnectNamedPipe(h_pipe)
            except Exception:
                pass
            try:
                win32file.CloseHandle(h_pipe)
            except Exception:
                pass


class ControlPipeClient:
    """Thread-safe local Named Pipe client for GUI / CLI / installer commands."""

    def __init__(self, pipe_name: Optional[str] = None, timeout_ms: int = DEFAULT_TIMEOUT_MS):
        self._pipe_name = pipe_name
        self.timeout_ms = max(100, int(timeout_ms))

    @property
    def pipe_name(self) -> str:
        return self._pipe_name or str(config.PIPE_NAME)

    def _connect(self, timeout_ms: int):
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        pname = self.pipe_name
        while True:
            try:
                return win32file.CreateFile(
                    pname,
                    win32con.GENERIC_READ | win32con.GENERIC_WRITE,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    win32file.FILE_FLAG_OVERLAPPED,
                    None,
                )
            except pywintypes.error as exc:
                rem_ms = int((deadline - time.monotonic()) * 1000)
                if exc.winerror == ERROR_PIPE_BUSY and rem_ms > 0:
                    try:
                        win32pipe.WaitNamedPipe(pname, min(rem_ms, 500))
                    except pywintypes.error:
                        time.sleep(0.02)
                    continue
                if exc.winerror == ERROR_FILE_NOT_FOUND:
                    raise PipeUnavailableError(f"Pipe not found: {pname}") from exc
                raise PipeUnavailableError(f"Pipe connect failed ({pname}): {exc}") from exc

    def is_available(self, timeout_ms: int = 400) -> bool:
        try:
            h = self._connect(timeout_ms)
            win32file.CloseHandle(h)
            return True
        except Exception:
            return False

    def request(self, payload: Dict[str, Any], timeout_ms: Optional[int] = None) -> Dict[str, Any]:
        eff_timeout = self.timeout_ms if timeout_ms is None else max(100, int(timeout_ms))
        out_bytes = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        if len(out_bytes) > MAX_FRAME_BYTES:
            raise ValueError("IPC request exceeds 64 KB limit")

        h = self._connect(eff_timeout)
        try:
            _overlapped_write_all(h, out_bytes, eff_timeout)
            raw = _overlapped_read_line(h, eff_timeout)
            if not raw:
                raise PipeUnavailableError("Empty response from collector pipe")
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                return {"ok": True, "result": parsed}
            return parsed
        finally:
            try:
                win32file.CloseHandle(h)
            except Exception:
                pass

    def send_command(self, cmd: str, timeout_ms: Optional[int] = None, **kwargs: Any) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"cmd": cmd}
        payload.update(kwargs)
        return self.request(payload, timeout_ms=timeout_ms)
