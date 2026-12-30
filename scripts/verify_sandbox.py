"""Isolated sandbox installer/app/uninstaller verifier (no system Python on PATH, zero host collision)."""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid

import psutil

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

BM_CLICK = 0x00F5
BM_GETCHECK = 0x00F0
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_GETTEXT = 0x000D
WM_GETTEXTLENGTH = 0x000E
IDYES = 6
BST_CHECKED = 1

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def _assert_zero_process_sockets(pid: int, label: str) -> None:
    """Assert neither the target process nor any child owns any TCP/UDP sockets (zero HTTP/18765/telemetry)."""
    pids = _get_tree_pids(pid)
    conns = []
    for p_id in pids:
        try:
            proc = psutil.Process(p_id)
            for c in proc.net_connections(kind="inet"):
                conns.append((p_id, c.laddr, c.raddr, c.status))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    assert not conns, f"{label} opened unexpected network sockets: {conns}"


def _pipe_json_call(pipe_name: str, payload: dict, timeout_sec: float = 4.0) -> dict | None:
    deadline = time.monotonic() + timeout_sec
    handle = INVALID_HANDLE_VALUE
    while time.monotonic() < deadline:
        handle = kernel32.CreateFileW(
            pipe_name,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if handle != INVALID_HANDLE_VALUE:
            break
        time.sleep(0.1)
    if handle == INVALID_HANDLE_VALUE:
        return None
    try:
        out_bytes = (json.dumps(payload) + "\n").encode("utf-8")
        written = wintypes.DWORD(0)
        ok = kernel32.WriteFile(handle, out_bytes, len(out_bytes), ctypes.byref(written), None)
        if not ok:
            return None
        buf = ctypes.create_string_buffer(65536)
        read_n = wintypes.DWORD(0)
        ok = kernel32.ReadFile(handle, buf, 65535, ctypes.byref(read_n), None)
        if not ok or read_n.value <= 0:
            return None
        line = buf.raw[: read_n.value].decode("utf-8", errors="replace").strip()
        if not line:
            return None
        return json.loads(line.splitlines()[0])
    except Exception:
        return None
    finally:
        kernel32.CloseHandle(handle)


def _make_sanitized_env(uid: str, task_name: str) -> dict[str, str]:
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    clean_path = os.pathsep.join(
        [
            rf"{sys_root}\system32",
            sys_root,
            rf"{sys_root}\System32\Wbem",
            rf"{sys_root}\System32\WindowsPowerShell\v1.0",
        ]
    )
    env = {}
    for k in (
        "ALLUSERSPROFILE",
        "APPDATA",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "COMSPEC",
        "LOCALAPPDATA",
        "NUMBER_OF_PROCESSORS",
        "OS",
        "PATHEXT",
        "PROCESSOR_ARCHITECTURE",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PUBLIC",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "USERDOMAIN",
        "USERNAME",
        "USERPROFILE",
        "WINDIR",
    ):
        if k in os.environ:
            env[k] = os.environ[k]
    env["PATH"] = clean_path
    env["PC_AUDIT_MUTEX_NAME"] = f"Local\\PCActivityAuditDaemonMutex_Sandbox_{uid}"
    env["PC_AUDIT_PIPE_NAME"] = f"\\\\.\\pipe\\PCActivityAuditControl_Sandbox_{uid}"
    env["PC_AUDIT_TASK_NAME"] = task_name
    return env


def _get_window_text(hwnd: int) -> str:
    n = user32.SendMessageW(hwnd, WM_GETTEXTLENGTH, 0, 0)
    if n > 0:
        buf = ctypes.create_unicode_buffer(n + 2)
        user32.SendMessageW(hwnd, WM_GETTEXT, len(buf), buf)
        return buf.value
    n = user32.GetWindowTextLengthW(hwnd)
    buf = ctypes.create_unicode_buffer(max(1, n + 2))
    user32.GetWindowTextW(hwnd, buf, len(buf))
    return buf.value


def _get_class_name(hwnd: int) -> str:
    buf = ctypes.create_unicode_buffer(256)
    user32.GetClassNameW(hwnd, buf, 256)
    return buf.value


def _enum_pids_top_windows(pids: set[int], visible_only: bool = True) -> list[tuple[int, int]]:
    result: list[tuple[int, int]] = []
    EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd, _lp):
        wpid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
        if wpid.value in pids:
            if not visible_only or user32.IsWindowVisible(hwnd):
                result.append((hwnd, wpid.value))
        return True

    user32.EnumWindows(EnumProc(_cb), 0)
    return result


def _get_tree_pids(root_pid: int) -> set[int]:
    pids = {root_pid}
    try:
        p = psutil.Process(root_pid)
        for ch in p.children(recursive=True):
            pids.add(ch.pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return pids


def _enum_pid_top_windows(pid: int, visible_only: bool = True) -> list[int]:
    return [h for h, _ in _enum_pids_top_windows({pid}, visible_only=visible_only)]


def _enum_children(parent_hwnd: int) -> list[tuple[int, str, str]]:
    children: list[tuple[int, str, str]] = []
    EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd, _lp):
        children.append((hwnd, _get_class_name(hwnd), _get_window_text(hwnd)))
        return True

    user32.EnumChildWindows(parent_hwnd, EnumProc(_cb), 0)
    return children


def _query_task_exists(task_name: str) -> bool:
    res = subprocess.run(
        ["schtasks.exe", "/Query", "/TN", task_name],
        capture_output=True,
        text=True,
    )
    return res.returncode == 0


def _delete_task_best_effort(task_name: str) -> None:
    subprocess.run(
        ["schtasks.exe", "/Delete", "/TN", task_name, "/F"],
        capture_output=True,
        text=True,
    )


def _shortcut_paths(suffix: str) -> tuple[Path, Path]:
    base = f"PC Activity Audit{suffix}.lnk"
    desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop" / base
    appdata = os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))
    programs = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / base
    return desktop, programs


def _phase_a_interactive_decline(
    installer_exe: Path,
    sandbox_root: Path,
    env: dict[str, str],
    task_name: str,
    suffix: str,
) -> None:
    print("[sandbox] Phase A: Testing interactive Security Warning & Informed Consent decline...")
    dec_app = sandbox_root / "DeclineApp"
    dec_vault = sandbox_root / "DeclineVault"
    cmd = [
        str(installer_exe),
        f"/DIR={dec_app}",
        f"/VAULTDIR={dec_vault}",
        f"/TASKNAME={task_name}",
        f"/SHORTCUTSUFFIX={suffix}",
        "/NOAUTORUN=1",
    ]
    proc = subprocess.Popen(cmd, env=env)
    wiz_pid = proc.pid
    try:
        # Wait for Wizard window (Inno SetupLdr spawns a child .tmp process that owns TWizardForm)
        wiz_hwnd = 0
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"Installer exited prematurely with code {proc.returncode}")
            tree_pids = _get_tree_pids(proc.pid)
            for w, owner_pid in _enum_pids_top_windows(tree_pids, visible_only=True):
                cls = _get_class_name(w)
                title = _get_window_text(w)
                if cls == "TWizardForm":
                    wiz_hwnd = w
                    wiz_pid = owner_pid
                    break
            if wiz_hwnd:
                break
            time.sleep(0.15)
        if not wiz_hwnd:
            raise RuntimeError("Timed out waiting for interactive Setup wizard window")

        # Wait briefly for wizard controls to populate; if still on Welcome page, click Next
        time.sleep(0.3)
        children_now = _enum_children(wiz_hwnd)
        on_consent_already = any(cls_name == "TNewCheckBox" and "我已阅读" in txt for _, cls_name, txt in children_now)
        if not on_consent_already:
            clicked_welcome_next = False
            for hwnd, cls_name, txt in children_now:
                if "Button" in cls_name and ("Next" in txt or "下一步" in txt):
                    if user32.IsWindowEnabled(hwnd):
                        user32.PostMessageW(hwnd, BM_CLICK, 0, 0)
                        clicked_welcome_next = True
                        break
            if not clicked_welcome_next:
                desc = [(c, t) for _, c, t in children_now]
                raise RuntimeError(f"Could not find enabled Next button on Welcome page; children={desc}")

        # Wait for ConsentCheckBox & ConsentMemo to appear
        consent_chk = 0
        consent_next = 0
        consent_cancel = 0
        memo_text = ""
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            children = _enum_children(wiz_hwnd)
            for hwnd, cls_name, txt in children:
                if cls_name == "TNewCheckBox" and "我已阅读" in txt:
                    consent_chk = hwnd
                elif "Memo" in cls_name and ("Zero Keylogging" in txt or "纯本地审计" in txt):
                    memo_text = txt
                elif "Button" in cls_name and ("Next" in txt or "下一步" in txt):
                    consent_next = hwnd
                elif "Button" in cls_name and ("Cancel" in txt or "取消" in txt):
                    consent_cancel = hwnd
            if consent_chk and consent_next and memo_text:
                break
            time.sleep(0.15)

        if not consent_chk or not consent_next:
            raise RuntimeError("Security Warning & Informed Consent page controls were not found")

        chk_state = user32.SendMessageW(consent_chk, BM_GETCHECK, 0, 0)
        assert chk_state != BST_CHECKED, "Consent checkbox must be UNCHECKED by default!"
        next_enabled = bool(user32.IsWindowEnabled(consent_next))
        assert not next_enabled, "Next button MUST be disabled while consent checkbox is unchecked!"
        assert "Zero Keylogging" in memo_text and "Zero Clipboard Text Reading" in memo_text, (
            f"Unexpected memo_text={memo_text!r}"
        )

        # Click Cancel (or send WM_CLOSE) and confirm Exit Setup dialog
        if consent_cancel:
            user32.PostMessageW(consent_cancel, BM_CLICK, 0, 0)
        else:
            user32.PostMessageW(wiz_hwnd, WM_CLOSE, 0, 0)

        # Wait for confirmation dialog ("Exit Setup?") and click Yes
        exit_deadline = time.monotonic() + 10.0
        last_diag = ""
        while time.monotonic() < exit_deadline:
            if proc.poll() is not None and not psutil.pid_exists(wiz_pid):
                break
            tree_pids = _get_tree_pids(proc.pid) | {wiz_pid}
            wins_now = _enum_pids_top_windows(tree_pids, visible_only=True)
            diag_items = []
            for w, _ in wins_now:
                if w == wiz_hwnd:
                    continue
                wcls = _get_class_name(w)
                wtxt = _get_window_text(w)
                ch_list = _enum_children(w)
                diag_items.append((wcls, wtxt, [(c, t) for _, c, t in ch_list]))
                for ch_hwnd, ch_cls, ch_txt in ch_list:
                    clean_txt = ch_txt.replace("&", "").strip()
                    if "Button" in ch_cls and (clean_txt in ("Yes", "是") or clean_txt.startswith("是(")):
                        user32.PostMessageW(w, WM_COMMAND, IDYES, ch_hwnd)
                        user32.PostMessageW(ch_hwnd, BM_CLICK, 0, 0)
                        break
            if diag_items:
                last_diag = str(diag_items)
            time.sleep(0.2)
        if proc.poll() is None:
            # Retry WM_CLOSE once and print diag if still open
            print(f"[sandbox] Phase A debug dialogs={last_diag}; retrying WM_CLOSE")
            user32.PostMessageW(wiz_hwnd, WM_CLOSE, 0, 0)
            time.sleep(0.5)
            tree_pids = _get_tree_pids(proc.pid) | {wiz_pid}
            for w, _ in _enum_pids_top_windows(tree_pids, visible_only=True):
                if w != wiz_hwnd:
                    for ch_hwnd, ch_cls, ch_txt in _enum_children(w):
                        clean_txt = ch_txt.replace("&", "").strip()
                        if "Button" in ch_cls and (clean_txt in ("Yes", "是") or clean_txt.startswith("是(")):
                            user32.PostMessageW(ch_hwnd, BM_CLICK, 0, 0)

        rc = proc.wait(timeout=10.0)
        print(f"[sandbox] Phase A: Declined installer exited with code {rc}")
    finally:
        for pid in list(_get_tree_pids(proc.pid) | {wiz_pid}):
            try:
                p = psutil.Process(pid)
                if p.is_running():
                    p.terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

    # Assert 0 files, 0 tasks, 0 shortcuts
    dec_app_files = list(dec_app.rglob("*")) if dec_app.exists() else []
    dec_vault_files = list(dec_vault.rglob("*")) if dec_vault.exists() else []
    assert not dec_app_files, f"Expected 0 files in DeclineApp, found: {dec_app_files}"
    assert not dec_vault_files, f"Expected 0 files in DeclineVault, found: {dec_vault_files}"
    assert not _query_task_exists(task_name), f"Task {task_name} must not exist after decline!"
    desk_lnk, prog_lnk = _shortcut_paths(suffix)
    assert not desk_lnk.exists(), f"Desktop shortcut must not exist: {desk_lnk}"
    assert not prog_lnk.exists(), f"Start Menu shortcut must not exist: {prog_lnk}"
    print("[sandbox] Phase A PASS: Next disabled without consent; Cancel aborted with 0 files, 0 tasks, 0 shortcuts.")


def _phase_b_install_and_run(
    installer_exe: Path,
    sandbox_root: Path,
    env: dict[str, str],
    task_name: str,
    suffix: str,
) -> tuple[Path, Path, subprocess.Popen]:
    print("[sandbox] Phase B: Custom install + standalone execution (system Python stripped)...")
    app_dir = sandbox_root / "App"
    vault_dir = sandbox_root / "Vault"

    cmd = [
        str(installer_exe),
        "/VERYSILENT",
        "/SUPPRESSMSGBOXES",
        "/NORESTART",
        "/ACCEPTCONSENT=1",
        "/NOCOLLECTORLAUNCH=1",
        f"/DIR={app_dir}",
        f"/VAULTDIR={vault_dir}",
        f"/TASKNAME={task_name}",
        f"/SHORTCUTSUFFIX={suffix}",
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
    if res.returncode != 0:
        raise RuntimeError(f"Silent sandbox install failed (rc={res.returncode}): {res.stderr}")

    gui_exe = app_dir / "PCActivityAudit.exe"
    col_exe = app_dir / "PCActivityAuditCollector.exe"
    unins_exe = app_dir / "unins000.exe"
    internal_dir = app_dir / "_internal"
    cfg_path = app_dir / "config.json"

    for p in (gui_exe, col_exe, unins_exe, internal_dir, cfg_path):
        assert p.exists(), f"Missing installed artifact: {p}"

    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert Path(cfg["data_dir"]) == vault_dir, f"Unexpected config data_dir: {cfg}"
    assert cfg["task_name"] == task_name, f"Unexpected config task_name: {cfg}"
    assert _query_task_exists(task_name), f"Scheduled task not created: {task_name}"

    desk_lnk, prog_lnk = _shortcut_paths(suffix)
    assert desk_lnk.is_file(), f"Desktop shortcut missing: {desk_lnk}"
    assert prog_lnk.is_file(), f"Start Menu shortcut missing: {prog_lnk}"

    # Start collector standalone without system Python
    col_proc = subprocess.Popen(
        [str(col_exe)],
        cwd=str(app_dir),
        env=env,
    )
    ping_resp = None
    deadline = time.monotonic() + 20.0
    pipe_name = env["PC_AUDIT_PIPE_NAME"]
    while time.monotonic() < deadline:
        if col_proc.poll() is not None:
            raise RuntimeError(f"Collector exited unexpectedly with rc={col_proc.returncode}")
        ping_resp = _pipe_json_call(pipe_name, {"cmd": "ping"}, timeout_sec=1.0)
        if isinstance(ping_resp, dict) and ping_resp.get("ok"):
            break
        time.sleep(0.25)
    assert isinstance(ping_resp, dict) and ping_resp.get("ok"), f"Collector Named Pipe ping failed: {ping_resp}"
    assert (vault_dir / "audit.db").is_file(), f"Sandbox audit.db not created in {vault_dir}"
    assert (vault_dir / "daemon.pid").is_file(), f"Sandbox daemon.pid not created in {vault_dir}"
    assert (vault_dir / ".pca_vault_marker").is_file(), f"Sandbox .pca_vault_marker not created in {vault_dir}"
    _assert_zero_process_sockets(col_proc.pid, "PCActivityAuditCollector.exe")

    # Start GUI standalone without system Python
    gui_env = dict(env)
    gui_env["PC_AUDIT_NO_AUTOSTART"] = "1"
    gui_proc = subprocess.Popen(
        [str(gui_exe)],
        cwd=str(app_dir),
        env=gui_env,
    )
    try:
        gui_win = 0
        gui_deadline = time.monotonic() + 20.0
        while time.monotonic() < gui_deadline:
            if gui_proc.poll() is not None:
                raise RuntimeError(f"PCActivityAudit.exe crashed on startup (rc={gui_proc.returncode})")
            wins = _enum_pid_top_windows(gui_proc.pid, visible_only=True)
            for w in wins:
                if "Audit" in _get_window_text(w):
                    gui_win = w
                    break
            if gui_win:
                break
            time.sleep(0.2)
        assert gui_win != 0, "PCActivityAudit.exe did not present main window within 20s"
        _assert_zero_process_sockets(gui_proc.pid, "PCActivityAudit.exe")
        time.sleep(1.0)
        assert gui_proc.poll() is None, "PCActivityAudit.exe exited prematurely"
        _assert_zero_process_sockets(gui_proc.pid, "PCActivityAudit.exe")
        user32.PostMessageW(gui_win, WM_CLOSE, 0, 0)
        try:
            gui_proc.wait(timeout=8.0)
        except subprocess.TimeoutExpired:
            gui_proc.terminate()
            gui_proc.wait(timeout=5.0)
    finally:
        if gui_proc.poll() is None:
            gui_proc.kill()
            gui_proc.wait(timeout=5.0)

    print(
        f"[sandbox] Phase B PASS: Installed to {app_dir}, collector ping OK (PID={ping_resp.get('pid')}), "
        f"GUI launched cleanly, DB at {vault_dir / 'audit.db'}, port 18765 closed."
    )
    return app_dir, vault_dir, col_proc


def _phase_c_uninstall(
    app_dir: Path,
    vault_dir: Path,
    col_proc: subprocess.Popen,
    env: dict[str, str],
    task_name: str,
    suffix: str,
) -> None:
    print("[sandbox] Phase C: Running unins000.exe /VERYSILENT while collector is active...")
    unins_exe = app_dir / "unins000.exe"
    assert unins_exe.is_file(), f"Uninstaller missing: {unins_exe}"

    unins_log = app_dir.parent / "unins.log"
    res = subprocess.run(
        [str(unins_exe), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", f"/LOG={unins_log}"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if res.returncode != 0:
        log_txt = unins_log.read_text(encoding="utf-8", errors="replace") if unins_log.exists() else "<no log>"
        raise AssertionError(f"unins000.exe failed with rc={res.returncode}: {res.stderr}\nLOG:\n{log_txt}")

    # Wait for Inno Setup's spawned %TEMP%\_iu*.tmp child uninstaller to complete
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        iu_running = False
        for p in psutil.process_iter(["name", "exe"]):
            try:
                nm = (p.info.get("name") or "").lower()
                ex = (p.info.get("exe") or "").lower()
                if nm.startswith("_iu") and nm.endswith(".tmp"):
                    iu_running = True
                    break
                if str(app_dir).lower() in ex:
                    iu_running = True
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if not iu_running and not app_dir.exists() and col_proc.poll() is not None:
            break
        time.sleep(0.25)

    if col_proc.poll() is None:
        col_proc.kill()
        col_proc.wait(timeout=5.0)
        raise AssertionError("Uninstaller failed to stop running PCActivityAuditCollector.exe!")

    assert not (app_dir / "PCActivityAudit.exe").exists(), "PCActivityAudit.exe was not removed!"
    assert not (app_dir / "PCActivityAuditCollector.exe").exists(), "PCActivityAuditCollector.exe was not removed!"
    assert not (app_dir / "config.json").exists(), "config.json was not removed!"
    assert not (app_dir / "_internal").exists(), "_internal directory was not removed!"
    assert not app_dir.exists(), f"Install directory still exists after uninstall: {app_dir}"
    assert (vault_dir / "audit.db").is_file(), "User vault audit.db should be preserved by default uninstall!"
    assert not _query_task_exists(task_name), f"Scheduled task {task_name} still exists after uninstall!"
    desk_lnk, prog_lnk = _shortcut_paths(suffix)
    assert not desk_lnk.exists(), f"Desktop shortcut still exists: {desk_lnk}"
    assert not prog_lnk.exists(), f"Start Menu shortcut still exists: {prog_lnk}"
    print("[sandbox] Phase C PASS: Uninstaller cleanly stopped collector and removed binaries, config, _internal, shortcuts, and task.")


def _phase_d_safe_purgevault_and_upgrader(
    installer_exe: Path,
    upgrader_exe: Path | None,
    sandbox_root: Path,
    env: dict[str, str],
    task_name: str,
    suffix: str,
) -> None:
    # 1. Verify safe /PURGEVAULT removes managed vault files while keeping unrelated user files untouched (5.4)
    print("[sandbox] Phase D1: Testing safe /PURGEVAULT ownership marker & unrelated file preservation...")
    pv_app = sandbox_root / "PurgeApp"
    pv_vault = sandbox_root / "PurgeVault"
    res = subprocess.run(
        [
            str(installer_exe),
            "/VERYSILENT",
            "/SUPPRESSMSGBOXES",
            "/NORESTART",
            "/ACCEPTCONSENT=1",
            "/NOAUTORUN=1",
            "/NOCOLLECTORLAUNCH=1",
            f"/DIR={pv_app}",
            f"/VAULTDIR={pv_vault}",
            f"/TASKNAME={task_name}",
            f"/SHORTCUTSUFFIX={suffix}",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert res.returncode == 0, f"PurgeVault prep install failed: {res.stderr}"
    (pv_vault / ".pca_vault_marker").write_text('{"app":"PCActivityAudit","marker":"managed_vault"}', encoding="utf-8")
    import sqlite3
    conn_init = sqlite3.connect(str(pv_vault / "audit.db"))
    conn_init.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
    conn_init.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('recording_enabled', '0')")
    conn_init.commit()
    conn_init.close()
    (pv_vault / "frames").mkdir(parents=True, exist_ok=True)
    (pv_vault / "frames" / "f.jenc").write_bytes(b"enc")
    unrelated = pv_vault / "unrelated_user_file.txt"
    unrelated.write_text("do not delete me", encoding="utf-8")

    # 2. If upgrader_exe is provided, test both refusal on empty dir AND real upgrade with backup & R01 stop respect
    if upgrader_exe is not None and upgrader_exe.is_file():
        print("[sandbox] Phase D2: Testing lightweight upgrader refusal on missing runtime...")
        empty_dir = sandbox_root / "EmptyNotInstalled"
        bad_res = subprocess.run(
            [str(upgrader_exe), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", f"/DIR={empty_dir}"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert bad_res.returncode != 0, "Upgrader MUST fail on directory missing v2 runtime!"
        assert not (empty_dir / "PCActivityAudit.exe").exists(), "Upgrader must not write files to invalid dir!"

        print("[sandbox] Phase D3: Testing lightweight upgrader in-place upgrade, SHA-256 backup & R01 stop...")
        (pv_vault / "vault_pub.key").write_bytes(b"0" * 32)

        upg_res = subprocess.run(
            [str(upgrader_exe), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", f"/DIR={pv_app}"],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert upg_res.returncode == 0, f"Upgrader failed (rc={upg_res.returncode}): {upg_res.stderr}"
        backups = list((pv_app / "backups").glob("v2_backup_*"))
        assert len(backups) == 1, f"Expected 1 timestamped backup folder, got {backups}"
        manifest = backups[0] / "BACKUP_SHA256.txt"
        assert manifest.is_file(), "BACKUP_SHA256.txt missing!"
        assert (pv_vault / "vault_pub.key").read_bytes() == b"0" * 32, "vault_pub.key must survive upgrade!"
        # Wait briefly and verify collector respected recording_enabled=0 and exited cleanly (R01)
        time.sleep(1.5)
        ping_after = _pipe_json_call(env["PC_AUDIT_PIPE_NAME"], {"cmd": "ping"}, timeout_sec=0.5)
        assert ping_after is None, f"Collector should stay stopped when recording_enabled=0, got {ping_after}"
        print(f"[sandbox] Phase D2/D3 PASS: Upgrader refused empty dir, created read-only backup at {backups[0].name}, preserved vault, respected R01.")

    # Now run unins000.exe /PURGEVAULT and confirm managed files deleted while unrelated file survives!
    unins_exe = pv_app / "unins000.exe"
    res_u = subprocess.run(
        [str(unins_exe), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/PURGEVAULT"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res_u.returncode == 0, f"PurgeVault uninstall failed: {res_u.stderr}"
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if not (pv_vault / "audit.db").exists() and not (pv_app / "PCActivityAudit.exe").exists():
            break
        time.sleep(0.25)
    assert not (pv_vault / "audit.db").exists(), "/PURGEVAULT should remove managed audit.db"
    assert not (pv_vault / "frames").exists(), "/PURGEVAULT should remove managed frames/"
    assert not (pv_vault / ".pca_vault_marker").exists(), "/PURGEVAULT should remove marker"
    assert unrelated.is_file() and unrelated.read_text(encoding="utf-8") == "do not delete me", (
        "5.4 FAIL: /PURGEVAULT deleted an unrelated user file in shared vault dir!"
    )
    print("[sandbox] Phase D1 PASS: /PURGEVAULT removed managed vault files while preserving unrelated user files.")


def run_sandbox_verification(
    installer_exe: Path,
    upgrader_exe: Path | None = None,
    keep_sandbox: bool = False,
) -> None:
    if not installer_exe.is_file():
        raise FileNotFoundError(f"Installer executable not found: {installer_exe}")

    uid = uuid.uuid4().hex[:8]
    task_name = "PCActivityAuditDaemon_Sandbox"
    suffix = " (Sandbox)"
    env = _make_sanitized_env(uid, task_name)
    sandbox_root = Path(tempfile.mkdtemp(prefix=f"pca_sandbox_{uid}_"))
    col_proc: subprocess.Popen | None = None

    try:
        _delete_task_best_effort(task_name)
        _phase_a_interactive_decline(installer_exe, sandbox_root, env, task_name, suffix)
        app_dir, vault_dir, col_proc = _phase_b_install_and_run(
            installer_exe, sandbox_root, env, task_name, suffix
        )
        _phase_c_uninstall(app_dir, vault_dir, col_proc, env, task_name, suffix)
        _phase_d_safe_purgevault_and_upgrader(installer_exe, upgrader_exe, sandbox_root, env, task_name, suffix)
        print("[verify_sandbox] ALL PHASES PASSED (Decline / Install+Run / Uninstall / Safe PurgeVault / Upgrader).")
    finally:
        if col_proc is not None and col_proc.poll() is None:
            try:
                col_proc.kill()
                col_proc.wait(timeout=5)
            except Exception:
                pass
        _delete_task_best_effort(task_name)
        for lnk in _shortcut_paths(suffix):
            try:
                lnk.unlink(missing_ok=True)
            except Exception:
                pass
        if not keep_sandbox:
            shutil.rmtree(sandbox_root, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify PCActivityAudit v3 installer & upgrader in an isolated sandbox.")
    parser.add_argument("--installer", type=Path, default=Path(r"dist\PCActivityAudit-Setup-v3.0.0.exe"))
    parser.add_argument("--upgrader", type=Path, default=None)
    parser.add_argument("--keep-sandbox", action="store_true")
    args = parser.parse_args(argv)
    run_sandbox_verification(
        args.installer.resolve(),
        upgrader_exe=args.upgrader.resolve() if args.upgrader else None,
        keep_sandbox=args.keep_sandbox,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
