"""Rollback-safe in-place upgrade orchestrator for PC Activity Audit (v1 -> v2.0.0).

Protocol (SPEC §3.5):
1. Pre-flight gate: verify installer, vault, paths, and optional pytest pre-check.
2. Export existing Scheduled Task XML, disable task temporarily, and gracefully stop
   running collector (Named Pipe shutdown + process wait/terminate) so SQLite WAL is quiesced.
3. Create a SHA-256 verified, ACL-hardened, read-only backup of vault, mirror log, and task XML.
4. Install upgraded binaries via PCActivityAudit-Setup.exe (/VERYSILENT /ACCEPTCONSENT=1)
   and preserve exact data_dir / mirror_log_path / task_name in {install_dir}\\config.json.
5. Execute lossless schema & PIN v2 migration via migration.migrate_schema().
6. Verify post-upgrade DB integrity, schema version (2), auto_vacuum (INCREMENTAL),
   preserved row counts, key files, sample .jenc headers, live Named Pipe ping,
   port 18765 closed, and clean GUI launch.
7. On ANY failure in steps 4-6, automatically stop new processes, restore vault,
   mirror log, and original Scheduled Task from verified backup (clearing +R),
   verify restored SHA-256 checksums, and exit non-zero with diagnostics.
"""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from typing import Any, Dict, List, Optional

import psutil

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import config
from ipc import ControlPipeClient, PipeUnavailableError
import migration
from security_acl import atomic_write_text, clear_readonly_onerror, set_readonly_attr

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_DETACHED_PROCESS = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
_WM_CLOSE = 0x0010


def _default_install_dir() -> Path:
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    base = Path(local_app) if local_app else (Path.home() / "AppData" / "Local")
    return base / "PCActivityAudit"


def _resolve_mirror_log(vault_dir: Path, install_dir: Path, explicit: Optional[Path]) -> Path:
    if explicit is not None:
        return explicit
    cfg_file = install_dir / "config.json"
    if cfg_file.is_file():
        try:
            parsed = json.loads(cfg_file.read_text(encoding="utf-8"))
            if isinstance(parsed, dict) and parsed.get("mirror_log_path"):
                return Path(str(parsed["mirror_log_path"]))
        except Exception:
            pass
    return vault_dir.parent / "Mirror" / "audit_mirror.log"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _readonly_table_counts(db_path: Path) -> Dict[str, int]:
    if not db_path.is_file():
        return {t: 0 for t in migration.TABLES}
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    try:
        existing = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        out: Dict[str, int] = {}
        for t in migration.TABLES:
            if t in existing:
                out[t] = int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
            else:
                out[t] = 0
        return out
    finally:
        conn.close()


def _query_task_xml_bytes(task_name: str) -> Optional[bytes]:
    res = subprocess.run(
        ["schtasks.exe", "/Query", "/TN", task_name, "/XML"],
        capture_output=True,
        creationflags=_CREATE_NO_WINDOW,
        timeout=15,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout
    return None


def _set_task_enabled(task_name: str, enabled: bool) -> bool:
    flag = "/ENABLE" if enabled else "/DISABLE"
    res = subprocess.run(
        ["schtasks.exe", "/Change", "/TN", task_name, flag],
        capture_output=True,
        creationflags=_CREATE_NO_WINDOW,
        timeout=15,
        check=False,
    )
    return res.returncode == 0


def _delete_task(task_name: str) -> bool:
    res = subprocess.run(
        ["schtasks.exe", "/Delete", "/TN", task_name, "/F"],
        capture_output=True,
        creationflags=_CREATE_NO_WINDOW,
        timeout=15,
        check=False,
    )
    return res.returncode == 0


def _restore_task_from_xml(task_name: str, xml_path: Path) -> bool:
    _delete_task(task_name)
    res = subprocess.run(
        ["schtasks.exe", "/Create", "/XML", str(xml_path), "/TN", task_name, "/F"],
        capture_output=True,
        creationflags=_CREATE_NO_WINDOW,
        timeout=15,
        check=False,
    )
    if res.returncode == 0:
        _set_task_enabled(task_name, True)
        return True
    return False


def _find_target_processes(vault_dir: Path, install_dir: Path) -> List[psutil.Process]:
    """Identify running collector or GUI processes tied to this vault/install directory."""
    target_pids: Dict[int, psutil.Process] = {}
    pid_file = vault_dir / "daemon.pid"
    recorded_pid: Optional[int] = None
    if pid_file.is_file():
        try:
            recorded_pid = int(pid_file.read_text(encoding="utf-8").strip())
        except Exception:
            recorded_pid = None

    install_prefix = str(install_dir.resolve()).lower()
    root_prefix = str(ROOT_DIR.resolve()).lower()

    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            pid = int(proc.info["pid"])
            if pid == os.getpid():
                continue
            name = (proc.info.get("name") or "").lower()
            exe = (proc.info.get("exe") or "").lower()
            cmdline = " ".join(proc.info.get("cmdline") or []).lower()

            matched = False
            if name in ("pcactivityauditcollector.exe", "pcactivityaudit.exe"):
                if exe.startswith(install_prefix) or not exe:
                    matched = True
            elif name in ("python.exe", "pythonw.exe"):
                if (
                    ("collector.py" in cmdline or "web_server.py" in cmdline)
                    and (root_prefix in cmdline or (recorded_pid is not None and pid == recorded_pid))
                ):
                    matched = True
                elif recorded_pid is not None and pid == recorded_pid:
                    matched = True

            if matched:
                target_pids[pid] = proc
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return list(target_pids.values())


def _stop_collectors_and_gui(vault_dir: Path, install_dir: Path, pipe_name: str) -> List[int]:
    """Gracefully stop collector via Named Pipe shutdown, then terminate any remaining processes."""
    stopped_pids: List[int] = []
    client = ControlPipeClient(pipe_name=pipe_name, timeout_ms=1500)
    try:
        if client.is_available(timeout_ms=400):
            client.send_command("shutdown", timeout_ms=1500)
    except (PipeUnavailableError, OSError, Exception):
        pass

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        procs = _find_target_processes(vault_dir, install_dir)
        if not procs:
            return stopped_pids
        time.sleep(0.25)

    procs = _find_target_processes(vault_dir, install_dir)
    for proc in procs:
        try:
            stopped_pids.append(proc.pid)
            proc.terminate()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    _, alive = psutil.wait_procs(procs, timeout=8.0)
    for proc in alive:
        try:
            proc.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    if alive:
        psutil.wait_procs(alive, timeout=3.0)

    # Brief settle for Windows file locks on audit.db-wal / audit.db
    time.sleep(0.4)
    return stopped_pids


def _is_port_listening(host: str, port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.35)
    try:
        return sock.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def _verify_vault_files_and_jenc(vault_dir: Path, manifest_files: Dict[str, Any]) -> Dict[str, Any]:
    required_keys = ("vault_pub.key", "vault_master.json", "vault_pin.json")
    present_keys: List[str] = []
    for k in required_keys:
        if k in manifest_files:
            fp = vault_dir / k
            if not fp.is_file() or fp.stat().st_size <= 0:
                raise RuntimeError(f"Post-upgrade key file missing or empty: {fp}")
            present_keys.append(k)

    # Validate sample .jenc headers in frames/ and camera/
    checked_jenc = 0
    for sub in ("frames", "camera"):
        sub_dir = vault_dir / sub
        if not sub_dir.is_dir():
            continue
        for fp in sub_dir.rglob("*.jenc"):
            data = fp.read_bytes()
            if len(data) < 66 or data[:5] != b"JENC\x01":
                raise RuntimeError(f"Invalid .jenc header in {fp}")
            checked_jenc += 1
            if checked_jenc >= 5:
                break
        if checked_jenc >= 5:
            break

    return {"verified_key_files": present_keys, "checked_jenc_samples": checked_jenc}


def _wait_for_inno_uninstaller_exit(install_dir: Path, timeout_sec: float = 20.0) -> None:
    """Wait for Inno Setup's spawned %TEMP%\\_iu*.tmp child uninstaller and install_dir processes to exit."""
    install_prefix = str(install_dir.resolve()).lower()
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        pending = False
        for proc in psutil.process_iter(["name", "exe"]):
            try:
                nm = (proc.info.get("name") or "").lower()
                ex = (proc.info.get("exe") or "").lower()
                if (nm.startswith("_iu") and nm.endswith(".tmp")) or (
                    ex and ex.startswith(install_prefix)
                ):
                    pending = True
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if not pending:
            return
        time.sleep(0.25)


def _close_pid_windows(pid: int) -> None:
    user32 = ctypes.windll.user32
    EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd, _lp):
        wpid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
        if wpid.value == pid and user32.IsWindowVisible(hwnd):
            user32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
        return True

    user32.EnumWindows(EnumProc(_cb), 0)


def _smoke_check_gui(
    gui_exe: Path,
    install_dir: Path,
    launch_env: Dict[str, str],
    keep_open: bool = False,
) -> Dict[str, Any]:
    env = dict(launch_env)
    env["PC_AUDIT_NO_AUTOSTART"] = "1"
    proc = subprocess.Popen(
        [str(gui_exe)],
        cwd=str(install_dir),
        env=env,
        creationflags=_DETACHED_PROCESS,
    )
    try:
        time.sleep(2.5)
        rc = proc.poll()
        if rc is not None:
            raise RuntimeError(f"PCActivityAudit.exe exited prematurely during smoke check (rc={rc})")
        p = psutil.Process(proc.pid)
        conns = p.net_connections(kind="inet")
        if conns:
            raise RuntimeError(f"PCActivityAudit.exe opened unexpected network sockets: {conns}")
        if not keep_open:
            _close_pid_windows(proc.pid)
            try:
                proc.wait(timeout=6.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=4.0)
        return {"ok": True, "pid": proc.pid, "kept_open": keep_open}
    except Exception:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3.0)
        raise


def _run_pytest_preflight() -> None:
    cmd = [sys.executable, "-m", "pytest", "-q", str(ROOT_DIR / "tests")]
    env = os.environ.copy()
    env["QT_QPA_PLATFORM"] = "offscreen"
    env["PC_AUDIT_NO_AUTOSTART"] = "1"
    print(f"[upgrade] Running pre-flight pytest gate: {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=str(ROOT_DIR), env=env)
    if res.returncode != 0:
        raise RuntimeError(f"Pre-flight pytest gate failed with exit code {res.returncode}")


def run_upgrade(args: argparse.Namespace) -> Dict[str, Any]:
    vault_dir: Path = args.vault_dir.resolve()
    install_dir: Path = args.install_dir.resolve()
    installer: Path = args.installer.resolve()
    mirror_log: Path = _resolve_mirror_log(vault_dir, install_dir, args.mirror_log).resolve()
    task_name: str = str(args.task_name).strip() or config.DEFAULT_TASK_NAME
    pipe_name: str = str(args.pipe_name).strip() or config.DEFAULT_PIPE_NAME
    mutex_name: str = str(args.mutex_name).strip() or config.DEFAULT_MUTEX_NAME

    ts_tag = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.backup_root is not None:
        backup_dir = args.backup_root.resolve() / f"{vault_dir.name}_backup_{ts_tag}"
    else:
        backup_dir = vault_dir.parent / f"{vault_dir.name}_backup_{ts_tag}"

    # Step 1: Pre-flight Gate
    if not installer.is_file():
        raise FileNotFoundError(f"Installer executable not found: {installer}")
    if not vault_dir.is_dir():
        raise FileNotFoundError(f"Vault directory not found: {vault_dir}")
    db_path = vault_dir / "audit.db"
    if not db_path.is_file():
        raise FileNotFoundError(f"Vault database not found: {db_path}")
    if backup_dir.exists() and any(backup_dir.iterdir()):
        raise FileExistsError(f"Backup directory already exists and is non-empty: {backup_dir}")

    if not args.skip_pytest:
        _run_pytest_preflight()

    pre_counts = _readonly_table_counts(db_path)
    task_xml_bytes = _query_task_xml_bytes(task_name)
    task_existed = task_xml_bytes is not None
    active_procs = _find_target_processes(vault_dir, install_dir)

    if args.dry_run:
        plan = {
            "dry_run": True,
            "installer": str(installer),
            "install_dir": str(install_dir),
            "vault_dir": str(vault_dir),
            "mirror_log": str(mirror_log),
            "backup_dir": str(backup_dir),
            "task_name": task_name,
            "task_existed": task_existed,
            "active_target_pids": [p.pid for p in active_procs],
            "pre_counts": pre_counts,
        }
        print("[upgrade] DRY-RUN PLAN:")
        print(json.dumps(plan, indent=2, ensure_ascii=False))
        return plan

    # Step 2: Export task XML, disable task temporarily, stop existing collector
    print(f"[upgrade] Step 2: Disabling task '{task_name}' (existed={task_existed}) and stopping collector...")
    if task_existed:
        _set_task_enabled(task_name, False)
    stopped_pids = _stop_collectors_and_gui(vault_dir, install_dir, pipe_name)
    print(f"[upgrade] Quiesced processes: {stopped_pids}")

    # Step 3: Create verified read-only backup
    print(f"[upgrade] Step 3: Creating verified read-only backup at {backup_dir}...")
    extra_files: Dict[str, Path] = {}
    tmp_stage = Path(tempfile.mkdtemp(prefix="pca_upg_meta_"))
    try:
        if task_xml_bytes is not None:
            task_xml_tmp = tmp_stage / "scheduled_task.xml"
            task_xml_tmp.write_bytes(task_xml_bytes)
            extra_files["scheduled_task.xml"] = task_xml_tmp

        prev_cfg_file = install_dir / "config.json"
        if prev_cfg_file.is_file():
            prev_cfg_tmp = tmp_stage / "prev_config.json"
            shutil.copy2(prev_cfg_file, prev_cfg_tmp)
            extra_files["prev_config.json"] = prev_cfg_tmp

        manifest = migration.create_verified_backup(
            data_dir=vault_dir,
            backup_dir=backup_dir,
            mirror_log=mirror_log,
            extra_files=extra_files,
            make_readonly=True,
        )
    finally:
        shutil.rmtree(tmp_stage, ignore_errors=True)

    ok_bak, msg_bak = migration.verify_backup(backup_dir)
    if not ok_bak:
        raise RuntimeError(f"Backup verification failed before upgrade: {msg_bak}")
    pre_counts = manifest.get("table_counts", pre_counts)
    print(f"[upgrade] Backup verified (files={len(manifest.get('files', {}))}, counts={pre_counts})")

    had_install_dir = install_dir.exists()
    had_prev_cfg = (backup_dir / migration.BACKUP_META_DIR / "prev_config.json").is_file()
    task_xml_bak = backup_dir / migration.BACKUP_META_DIR / "scheduled_task.xml"

    # Steps 4-6 wrapped in automatic rollback guard
    try:
        # Step 4: Install upgraded binaries + preserve config.json
        print(f"[upgrade] Step 4: Installing binaries to {install_dir}...")
        install_cmd = [
            str(installer),
            "/VERYSILENT",
            "/SUPPRESSMSGBOXES",
            "/NORESTART",
            "/ACCEPTCONSENT=1",
            "/NOCOLLECTORLAUNCH=1",
            f"/DIR={install_dir}",
            f"/VAULTDIR={vault_dir}",
            f"/TASKNAME={task_name}",
        ]
        if args.shortcut_suffix:
            install_cmd.append(f"/SHORTCUTSUFFIX={args.shortcut_suffix}")
        if args.no_autorun:
            install_cmd.append("/NOAUTORUN=1")

        inst_res = subprocess.run(install_cmd, capture_output=True, text=True, timeout=180)
        if inst_res.returncode != 0:
            raise RuntimeError(
                f"Installer failed with code {inst_res.returncode}: {inst_res.stderr.strip()}"
            )

        cfg_payload: Dict[str, Any] = {
            "install_dir": str(install_dir),
            "data_dir": str(vault_dir),
            "mirror_log_path": str(mirror_log),
            "task_name": task_name,
        }
        if pipe_name != config.DEFAULT_PIPE_NAME:
            cfg_payload["pipe_name"] = pipe_name
        if mutex_name != config.DEFAULT_MUTEX_NAME:
            cfg_payload["mutex_name"] = mutex_name
        atomic_write_text(
            install_dir / "config.json",
            json.dumps(cfg_payload, indent=2, ensure_ascii=False) + "\n",
        )

        if args.simulate_failure == "post_install":
            raise RuntimeError("Injected failure after installer deployment (post_install)")

        # Step 5: Lossless schema & PIN v2 migration
        print(f"[upgrade] Step 5: Running schema & vault migration on {db_path}...")
        mig_res = migration.migrate_schema(db_path)
        print(f"[upgrade] Migration result: {mig_res}")

        if args.simulate_failure == "post_migrate":
            raise RuntimeError("Injected failure after schema migration (post_migrate)")

        # Step 6: Post-upgrade verification & service launch
        print("[upgrade] Step 6: Verifying post-upgrade DB, keys, .jenc samples, IPC & binaries...")
        ok_db, msg_db = migration.verify_migrated_db(db_path, min_counts=pre_counts)
        if not ok_db:
            raise RuntimeError(f"Post-upgrade DB verification failed: {msg_db}")

        vault_chk = _verify_vault_files_and_jenc(vault_dir, manifest.get("files", {}))

        if args.simulate_failure == "verify":
            raise RuntimeError("Injected failure during post-upgrade verification (verify)")

        col_exe = install_dir / "PCActivityAuditCollector.exe"
        gui_exe = install_dir / "PCActivityAudit.exe"
        if not col_exe.is_file() or not gui_exe.is_file():
            raise FileNotFoundError(f"Installed binaries missing under {install_dir}")

        launch_env = os.environ.copy()
        launch_env["PC_AUDIT_DATA_DIR"] = str(vault_dir)
        launch_env["PC_AUDIT_MIRROR_LOG"] = str(mirror_log)
        launch_env["PC_AUDIT_TASK_NAME"] = task_name
        if pipe_name != config.DEFAULT_PIPE_NAME:
            launch_env["PC_AUDIT_PIPE_NAME"] = pipe_name
        if mutex_name != config.DEFAULT_MUTEX_NAME:
            launch_env["PC_AUDIT_MUTEX_NAME"] = mutex_name

        col_proc = subprocess.Popen(
            [str(col_exe)],
            cwd=str(install_dir),
            env=launch_env,
            creationflags=_CREATE_NO_WINDOW | _DETACHED_PROCESS,
        )

        client = ControlPipeClient(pipe_name=pipe_name, timeout_ms=2000)
        ping_resp: Optional[Dict[str, Any]] = None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if col_proc.poll() is not None:
                raise RuntimeError(
                    f"New PCActivityAuditCollector.exe exited prematurely (rc={col_proc.returncode})"
                )
            try:
                resp = client.send_command("ping", timeout_ms=1000)
                if isinstance(resp, dict) and resp.get("ok"):
                    ping_resp = resp
                    break
            except Exception:
                time.sleep(0.25)

        if not ping_resp:
            raise RuntimeError(f"New collector Named Pipe ping timed out on {pipe_name}")

        if _is_port_listening("127.0.0.1", 18765):
            raise RuntimeError("Legacy HTTP port 18765 is unexpectedly listening after upgrade!")

        col_ps = psutil.Process(col_proc.pid)
        if col_ps.net_connections(kind="inet"):
            raise RuntimeError("New collector opened unexpected inet sockets!")

        gui_res: Dict[str, Any] = {"skipped": True}
        if not args.skip_gui_smoke:
            gui_res = _smoke_check_gui(
                gui_exe,
                install_dir,
                launch_env,
                keep_open=bool(args.keep_gui_open),
            )

        summary = {
            "ok": True,
            "vault_dir": str(vault_dir),
            "install_dir": str(install_dir),
            "mirror_log": str(mirror_log),
            "backup_dir": str(backup_dir),
            "migration": mig_res,
            "vault_check": vault_chk,
            "collector_ping": ping_resp,
            "gui_smoke": gui_res,
            "port_18765_closed": True,
        }
        print("[upgrade] SUCCESS:")
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return summary

    except BaseException as exc:
        print(f"\n[upgrade] ERROR encountered during upgrade: {exc}", file=sys.stderr)
        traceback.print_exc()
        print(f"[upgrade] Initiating AUTOMATIC ROLLBACK from {backup_dir}...", file=sys.stderr)

        try:
            _stop_collectors_and_gui(vault_dir, install_dir, pipe_name)
        except Exception as stop_exc:
            print(f"[rollback] Warning while stopping new processes: {stop_exc}", file=sys.stderr)

        rb_res = migration.rollback_from_backup(
            backup_dir=backup_dir,
            data_dir=vault_dir,
            mirror_log=mirror_log,
        )

        # Verify restored DB integrity & checksums against manifest
        restored_hashes_ok = True
        for rel, info in (manifest.get("files") or {}).items():
            fp = vault_dir / rel
            if not fp.is_file() or _sha256_file(fp) != info.get("sha256"):
                restored_hashes_ok = False
                print(f"[rollback] Checksum mismatch after restore: {rel}", file=sys.stderr)

        db_ok = False
        if db_path.is_file():
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
            try:
                db_ok = str(conn.execute("PRAGMA integrity_check").fetchone()[0]).lower() == "ok"
            finally:
                conn.close()

        # Restore or remove install_dir artifacts
        if had_prev_cfg:
            prev_cfg_bak = backup_dir / migration.BACKUP_META_DIR / "prev_config.json"
            shutil.copy2(prev_cfg_bak, install_dir / "config.json")
            set_readonly_attr(install_dir / "config.json", False)
        elif not had_install_dir and (install_dir / "unins000.exe").is_file():
            subprocess.run(
                [
                    str(install_dir / "unins000.exe"),
                    "/VERYSILENT",
                    "/SUPPRESSMSGBOXES",
                    "/NORESTART",
                ],
                creationflags=_CREATE_NO_WINDOW,
                timeout=60,
                check=False,
            )
            _wait_for_inno_uninstaller_exit(install_dir, timeout_sec=20.0)
            if install_dir.exists():
                shutil.rmtree(install_dir, onerror=clear_readonly_onerror)

        # Restore original scheduled task (must run after _iu*.tmp exits so DeleteScheduledTask cannot race)
        task_restored = False
        if task_existed and task_xml_bak.is_file():
            task_restored = _restore_task_from_xml(task_name, task_xml_bak)
        elif not task_existed:
            _delete_task(task_name)
            task_restored = True

        diag = {
            "ok": False,
            "rolled_back": True,
            "error": str(exc),
            "rollback_result": rb_res,
            "restored_hashes_ok": restored_hashes_ok,
            "restored_db_integrity_ok": db_ok,
            "task_restored": task_restored,
            "backup_dir": str(backup_dir),
        }
        print("[rollback] DIAGNOSTIC REPORT:", file=sys.stderr)
        print(json.dumps(diag, indent=2, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(1)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rollback-safe in-place upgrade for PC Activity Audit (v1 -> v2.0.0)."
    )
    parser.add_argument(
        "--vault-dir",
        type=Path,
        default=_default_install_dir() / "Vault",
        help="Path to the existing vault directory to back up and migrate in-place.",
    )
    parser.add_argument("--mirror-log", type=Path, default=None)
    parser.add_argument("--task-name", default=config.DEFAULT_TASK_NAME)
    parser.add_argument("--install-dir", type=Path, default=_default_install_dir())
    parser.add_argument(
        "--installer",
        type=Path,
        default=ROOT_DIR / "dist" / "PCActivityAudit-Setup.exe",
    )
    parser.add_argument("--backup-root", type=Path, default=None)
    parser.add_argument("--pipe-name", default=config.DEFAULT_PIPE_NAME)
    parser.add_argument("--mutex-name", default=config.DEFAULT_MUTEX_NAME)
    parser.add_argument("--shortcut-suffix", default="")
    parser.add_argument("--no-autorun", action="store_true")
    parser.add_argument("--skip-pytest", action="store_true")
    parser.add_argument("--skip-gui-smoke", action="store_true")
    parser.add_argument("--keep-gui-open", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--simulate-failure",
        choices=["none", "post_install", "post_migrate", "verify"],
        default="none",
    )
    args = parser.parse_args(argv)
    run_upgrade(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
