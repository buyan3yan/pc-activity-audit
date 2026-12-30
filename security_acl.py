"""Windows ACL hardening, attribute helpers, and crash-safe atomic file I/O."""
from __future__ import annotations

import ctypes
import logging
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import Union
from xml.sax.saxutils import escape as _xml_escape

import ntsecuritycon
import win32api
import win32security

logger = logging.getLogger("audit.acl")

FILE_ATTRIBUTE_READONLY = 0x0001
FILE_ATTRIBUTE_HIDDEN = 0x0002
FILE_ATTRIBUTE_SYSTEM = 0x0004
FILE_ATTRIBUTE_ARCHIVE = 0x0020

PathLike = Union[str, os.PathLike]


def _build_private_dacl(inherit: bool) -> win32security.ACL:
    """Build a DACL granting Full Control solely to current user, SYSTEM, and Administrators."""
    tok = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_QUERY,
    )
    try:
        user_sid = win32security.GetTokenInformation(tok, win32security.TokenUser)[0]
    finally:
        win32api.CloseHandle(tok)

    sys_sid = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid, None)
    admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid, None)

    dacl = win32security.ACL()
    flags = (
        (win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE)
        if inherit
        else 0
    )
    access = ntsecuritycon.FILE_ALL_ACCESS
    for sid in (user_sid, sys_sid, admin_sid):
        dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, flags, access, sid)
    return dacl


def harden_private_dir(path: PathLike, hidden_system: bool = False) -> bool:
    """Ensure directory exists and apply a protected DACL (User + SYSTEM + Administrators only)."""
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    ok = True
    try:
        dacl = _build_private_dacl(inherit=True)
        sec_info = (
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION
        )
        win32security.SetNamedSecurityInfo(
            str(p),
            win32security.SE_FILE_OBJECT,
            sec_info,
            None,
            None,
            dacl,
            None,
        )
    except Exception as exc:
        logger.warning("harden_private_dir ACL failed for %s: %s", p, exc)
        ok = False

    if hidden_system:
        try:
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(p))
            if attrs == -1:
                attrs = 0
            ctypes.windll.kernel32.SetFileAttributesW(
                str(p),
                (attrs | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) & ~FILE_ATTRIBUTE_READONLY,
            )
        except Exception as exc:
            logger.debug("SetFileAttributesW failed for dir %s: %s", p, exc)
    return ok


def harden_private_file(path: PathLike, hidden: bool = True) -> bool:
    """Apply a protected DACL (User + SYSTEM + Administrators only) and optional +H attribute."""
    p = Path(path)
    if not p.exists():
        return False
    ok = True
    try:
        dacl = _build_private_dacl(inherit=False)
        sec_info = (
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION
        )
        win32security.SetNamedSecurityInfo(
            str(p),
            win32security.SE_FILE_OBJECT,
            sec_info,
            None,
            None,
            dacl,
            None,
        )
    except Exception as exc:
        logger.warning("harden_private_file ACL failed for %s: %s", p, exc)
        ok = False

    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(p))
        if attrs == -1:
            attrs = FILE_ATTRIBUTE_ARCHIVE
        if hidden:
            new_attrs = attrs | FILE_ATTRIBUTE_HIDDEN
        else:
            new_attrs = attrs & ~FILE_ATTRIBUTE_HIDDEN
        ctypes.windll.kernel32.SetFileAttributesW(str(p), new_attrs)
    except Exception as exc:
        logger.debug("SetFileAttributesW failed for file %s: %s", p, exc)
    return ok


def set_readonly_attr(path: PathLike, readonly: bool = True) -> None:
    """Set or clear FILE_ATTRIBUTE_READONLY on a single file or directory."""
    p = str(path)
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(p)
        if attrs == -1:
            return
        if readonly:
            new_attrs = attrs | FILE_ATTRIBUTE_READONLY
        else:
            new_attrs = attrs & ~FILE_ATTRIBUTE_READONLY
        ctypes.windll.kernel32.SetFileAttributesW(p, new_attrs)
    except Exception:
        try:
            mode = os.stat(p).st_mode
            os.chmod(p, (mode & ~stat.S_IWRITE) if readonly else (mode | stat.S_IWRITE))
        except Exception:
            pass


def set_readonly_recursive(path: PathLike, readonly: bool = True) -> None:
    """Recursively set or clear FILE_ATTRIBUTE_READONLY across a directory tree."""
    root = Path(path)
    if not root.exists():
        return
    if root.is_file():
        set_readonly_attr(root, readonly)
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for fn in filenames:
            set_readonly_attr(os.path.join(dirpath, fn), readonly)
        for dn in dirnames:
            set_readonly_attr(os.path.join(dirpath, dn), readonly)
    set_readonly_attr(root, readonly)


def clear_readonly_onerror(func, path, exc_info) -> None:
    """shutil.rmtree error handler that strips +R before retrying removal."""
    set_readonly_attr(path, readonly=False)
    try:
        os.chmod(path, stat.S_IWRITE)
    except Exception:
        pass
    func(path)


def atomic_write_bytes(path: PathLike, data: bytes) -> None:
    """Crash-safe atomic write via same-directory temp file + flush + fsync + os.replace."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(
            dir=str(p.parent),
            prefix=f".{p.name}.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.replace(tmp_path, p)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def atomic_write_text(path: PathLike, text: str, encoding: str = "utf-8") -> None:
    """Crash-safe atomic UTF-8 text write."""
    atomic_write_bytes(path, text.encode(encoding))


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def query_autostart_state(task_name: str) -> tuple[Optional[bool], str]:
    """Return (True/False/None, detail) for Scheduled Task `task_name`.

    Distinguishes:
    - (True, "已启用") when task exists and is not disabled
    - (False, "未启用") when task does not exist or is disabled
    - (None, reason) on timeout or query failure (so UI shows '未知' instead of false '未启用')
    """
    tn = str(task_name or "").strip()
    if not tn:
        return (False, "未配置任务名")
    try:
        res = subprocess.run(
            ["schtasks", "/Query", "/TN", tn, "/FO", "LIST"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=_CREATE_NO_WINDOW,
            timeout=6,
            check=False,
        )
        if res.returncode == 0:
            out_txt = (res.stdout or b"").decode("mbcs", errors="ignore").lower()
            if "disabled" in out_txt or "已禁用" in out_txt:
                return (False, "任务存在但已禁用")
            return (True, "已启用")
        err_txt = (res.stderr or b"").decode("mbcs", errors="ignore").strip()
        # Standard "cannot find the file/path specified" -> task genuinely does not exist
        if res.returncode == 1 and ("cannot find" in err_txt.lower() or "找不到" in err_txt or not err_txt):
            return (False, "未启用")
        return (None, f"查询异常 (code={res.returncode})")
    except subprocess.TimeoutExpired:
        return (None, "任务计划查询超时")
    except Exception as exc:
        logger.debug("query_autostart_state failed for %s: %s", tn, exc)
        return (None, "任务计划查询失败")


def is_autostart_enabled(task_name: str) -> bool:
    """Return True if the Windows Scheduled Task `task_name` exists and is enabled."""
    state, _ = query_autostart_state(task_name)
    return state is True


def _get_current_user_sid_str() -> str:
    """Return current Windows user SID string dynamically at runtime (no PII stored in code)."""
    tok = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32security.TOKEN_QUERY,
    )
    try:
        user_sid = win32security.GetTokenInformation(tok, win32security.TokenUser)[0]
        return win32security.ConvertSidToStringSid(user_sid)
    finally:
        win32api.CloseHandle(tok)


def enable_autostart_task(
    task_name: str,
    collector_exe: PathLike,
    work_dir: PathLike,
) -> bool:
    """Create/update a dual-trigger (ONLOGON + 5-min repetition) Scheduled Task with zero PII."""
    tn = str(task_name or "").strip()
    if not tn:
        return False
    target = Path(collector_exe)
    wdir = Path(work_dir)
    user_sid = _get_current_user_sid_str()

    if target.suffix.lower() == ".py":
        py_exe = Path(sys.executable)
        pyw_exe = py_exe.with_name("pythonw.exe")
        cmd_str = str(pyw_exe if pyw_exe.is_file() else py_exe)
        args_xml = f"\n      <Arguments>\"{_xml_escape(str(target))}\"</Arguments>"
    else:
        cmd_str = str(target)
        args_xml = ""

    xml_text = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>PC Activity Audit local background collector</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{_xml_escape(user_sid)}</UserId>
    </LogonTrigger>
    <TimeTrigger>
      <Repetition>
        <Interval>PT5M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{_xml_escape(user_sid)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{_xml_escape(cmd_str)}</Command>{args_xml}
      <WorkingDirectory>{_xml_escape(str(wdir))}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""
    tmp_xml: str | None = None
    try:
        fd, tmp_xml = tempfile.mkstemp(prefix="pca_task_", suffix=".xml")
        with os.fdopen(fd, "wb") as f:
            f.write(xml_text.encode("utf-16"))
        res = subprocess.run(
            ["schtasks", "/Create", "/XML", tmp_xml, "/TN", tn, "/F"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=_CREATE_NO_WINDOW,
            timeout=15,
            check=False,
        )
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="ignore") or res.stdout.decode("utf-8", errors="ignore")
            logger.warning("enable_autostart_task failed for %s: %s", tn, err.strip())
            return False
        return True
    except Exception as exc:
        logger.warning("enable_autostart_task exception for %s: %s", tn, exc)
        return False
    finally:
        if tmp_xml is not None:
            try:
                os.unlink(tmp_xml)
            except OSError:
                pass


def disable_autostart_task(task_name: str) -> bool:
    """Delete the Windows Scheduled Task `task_name` cleanly."""
    tn = str(task_name or "").strip()
    if not tn:
        return False
    try:
        res = subprocess.run(
            ["schtasks", "/Delete", "/TN", tn, "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
            timeout=15,
            check=False,
        )
        return res.returncode == 0 or not is_autostart_enabled(tn)
    except Exception as exc:
        logger.warning("disable_autostart_task exception for %s: %s", tn, exc)
        return False
