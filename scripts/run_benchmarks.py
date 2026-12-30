"""Empirical before/after benchmark suite for PC Activity Audit.

Strictly uses isolated temporary directories for all synthetic benchmarks.
Only performs read-only inspection on E:\\PCActivityAudit and the running daemon.
"""
from __future__ import annotations

import argparse
import datetime
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import statistics
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((pct / 100.0) * (len(s) - 1)))))
    return round(float(s[idx]), 3)


def bench_process_poll(ticks: int = 10) -> Dict[str, Any]:
    import psutil

    # Full process_iter baseline (current collector approach)
    full_times: List[float] = []
    known_pids: Dict[int, tuple[str, str]] = {}
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            known_pids[p.info["pid"]] = (p.info.get("name") or "", p.info.get("exe") or "")
        except Exception:
            pass

    for _ in range(ticks):
        t0 = time.perf_counter()
        cur = {}
        for p in psutil.process_iter(["pid", "name", "exe"]):
            try:
                cur[p.info["pid"]] = (p.info.get("name") or "", p.info.get("exe") or "")
            except Exception:
                pass
        full_times.append((time.perf_counter() - t0) * 1000.0)

    # PID-diff target approach (only inspect new PIDs)
    diff_times: List[float] = []
    known_set = set(psutil.pids())
    for _ in range(ticks):
        t0 = time.perf_counter()
        cur_set = set(psutil.pids())
        for pid in cur_set - known_set:
            try:
                proc = psutil.Process(pid)
                _ = (proc.name(), proc.exe())
            except Exception:
                pass
        known_set = cur_set
        diff_times.append((time.perf_counter() - t0) * 1000.0)

    return {
        "ticks": ticks,
        "process_count": len(known_pids),
        "full_iter_mean_ms": round(statistics.mean(full_times), 3),
        "full_iter_p95_ms": _percentile(full_times, 95),
        "pid_diff_mean_ms": round(statistics.mean(diff_times), 3),
        "pid_diff_p95_ms": _percentile(diff_times, 95),
    }


def bench_sqlite_concurrency(tmp_dir: Path, total_writes: int = 200) -> Dict[str, Any]:
    import config
    import db as db_mod

    db_path = tmp_dir / "bench_audit.db"
    mirror_path = tmp_dir / "bench_mirror.log"
    os.environ["PC_AUDIT_DATA_DIR"] = str(tmp_dir)
    os.environ["PC_AUDIT_MIRROR_LOG"] = str(mirror_path)
    if hasattr(config, "reload_config"):
        config.reload_config()
    config.DATA_DIR = tmp_dir
    config.DB_PATH = db_path
    config.MIRROR_LOG_PATH = mirror_path
    db_mod._mirror_log = None

    audit_db = db_mod.AuditDB(db_path)

    write_latencies_ms: List[float] = []
    write_errors: List[str] = []
    read_errors: List[str] = []
    read_queries = 0
    stop_readers = threading.Event()
    stat_lock = threading.Lock()

    def _writer(worker_id: int, count: int) -> None:
        for i in range(count):
            t0 = time.perf_counter()
            try:
                now = time.time()
                audit_db.insert_event(
                    ts=now,
                    day="2026-12-30",
                    category="bench",
                    event_type="BENCH_WRITE",
                    summary=f"w{worker_id}-{i}",
                    detail="concurrent stress test",
                    severity="info",
                )
                dt = (time.perf_counter() - t0) * 1000.0
                with stat_lock:
                    write_latencies_ms.append(dt)
            except Exception as exc:
                with stat_lock:
                    write_errors.append(str(exc))

    def _reader() -> None:
        nonlocal read_queries
        while not stop_readers.is_set():
            conn = None
            try:
                conn = db_mod.open_readonly_db(db_path)
                conn.execute("SELECT COUNT(*) FROM events").fetchone()
                conn.execute("SELECT id, ts, summary FROM events ORDER BY ts DESC LIMIT 20").fetchall()
                with stat_lock:
                    read_queries += 1
            except Exception as exc:
                with stat_lock:
                    read_errors.append(str(exc))
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
            time.sleep(0.005)

    # Also open an external writer connection briefly or multi-thread AuditDB + concurrent readers
    readers = [threading.Thread(target=_reader, daemon=True) for _ in range(3)]
    for r in readers:
        r.start()

    writers_cnt = 4
    per_worker = total_writes // writers_cnt
    writers = [threading.Thread(target=_writer, args=(w, per_worker)) for w in range(writers_cnt)]
    t_start = time.perf_counter()
    for w in writers:
        w.start()
    for w in writers:
        w.join()
    stop_readers.set()
    for r in readers:
        r.join(timeout=2.0)
    elapsed_ms = (time.perf_counter() - t_start) * 1000.0

    wal_path = tmp_dir / "bench_audit.db-wal"
    wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0
    db_bytes = db_path.stat().st_size if db_path.exists() else 0

    # Check open_readonly_db mode (can it write?)
    ro_blocked = False
    ro_conn = None
    try:
        ro_conn = db_mod.open_readonly_db(db_path)
        try:
            ro_conn.execute("INSERT INTO meta(key, value) VALUES ('ro_probe', '1')")
            ro_conn.commit()
            ro_blocked = False
        except sqlite3.Error:
            ro_blocked = True
    finally:
        if ro_conn is not None:
            ro_conn.close()

    audit_db.prune_older_than(0.0)
    wal_after_prune = wal_path.stat().st_size if wal_path.exists() else 0

    audit_db.close()

    return {
        "total_writes": total_writes,
        "completed_writes": len(write_latencies_ms),
        "write_errors": len(write_errors),
        "read_queries": read_queries,
        "read_errors": len(read_errors),
        "elapsed_ms": round(elapsed_ms, 2),
        "write_p50_ms": _percentile(write_latencies_ms, 50),
        "write_p95_ms": _percentile(write_latencies_ms, 95),
        "db_bytes": db_bytes,
        "wal_bytes": wal_bytes,
        "wal_bytes_after_prune": wal_after_prune,
        "readonly_blocks_writes": ro_blocked,
    }


def bench_vault_crypto(iterations: int = 50) -> Dict[str, Any]:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from PIL import Image, ImageDraw
    import vault_crypto

    # Build synthetic 1920x1080 JPEG with realistic gradient/shapes
    img = Image.new("RGB", (1920, 1080), (24, 48, 76))
    draw = ImageDraw.Draw(img)
    for x in range(0, 1920, 80):
        draw.rectangle([x, 100, x + 40, 980], fill=(x % 255, 120, 180))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    jpg_bytes = buf.getvalue()

    priv_raw, pub_raw = vault_crypto.generate_x25519_keypair()
    pub_key = X25519PublicKey.from_public_bytes(pub_raw)

    enc_times: List[float] = []
    dec_times: List[float] = []
    last_blob = b""
    for _ in range(iterations):
        t0 = time.perf_counter()
        last_blob = vault_crypto.encrypt_frame_bytes(jpg_bytes, pub_key)
        enc_times.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        plain = vault_crypto.decrypt_frame_bytes(last_blob, priv_raw)
        dec_times.append((time.perf_counter() - t1) * 1000.0)
        assert plain == jpg_bytes

    return {
        "iterations": iterations,
        "jpeg_bytes": len(jpg_bytes),
        "jenc_bytes": len(last_blob),
        "encrypt_mean_ms": round(statistics.mean(enc_times), 3),
        "encrypt_p95_ms": _percentile(enc_times, 95),
        "decrypt_mean_ms": round(statistics.mean(dec_times), 3),
        "decrypt_p95_ms": _percentile(dec_times, 95),
    }


def bench_retention_scan(tmp_dir: Path, file_count: int = 1000) -> Dict[str, Any]:
    import config
    import db as db_mod
    import retention

    vault_dir = tmp_dir / "ret_vault"
    frames_dir = vault_dir / "frames"
    camera_dir = vault_dir / "camera"
    db_path = vault_dir / "audit.db"
    mirror_path = tmp_dir / "ret_mirror.log"

    os.environ["PC_AUDIT_DATA_DIR"] = str(vault_dir)
    os.environ["PC_AUDIT_MIRROR_LOG"] = str(mirror_path)
    if hasattr(config, "reload_config"):
        config.reload_config()
    config.DATA_DIR = vault_dir
    config.FRAMES_DIR = frames_dir
    config.CAMERA_DIR = camera_dir
    config.DB_PATH = db_path
    config.MIRROR_LOG_PATH = mirror_path
    db_mod._mirror_log = None

    assert config.DATA_DIR.resolve() == vault_dir.resolve(), "Refusing to benchmark outside isolated tmp_dir!"

    today = datetime.datetime.now().strftime("%Y-%m-%d")
    for i in range(file_count):
        hour = f"{i % 24:02d}"
        hdir = frames_dir / today / hour
        hdir.mkdir(parents=True, exist_ok=True)
        (hdir / f"frame_{i:04d}.jenc").write_bytes(b"JENC" + b"\x00" * 64)

    audit_db = db_mod.AuditDB(db_path)
    t0 = time.perf_counter()
    res = retention.enforce_retention(audit_db)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    audit_db.close()

    return {
        "synthetic_files": file_count,
        "enforce_retention_ms": round(elapsed_ms, 3),
        "measured_total_bytes": res.get("total_bytes", 0),
    }


def snapshot_live_daemon_readonly() -> Dict[str, Any]:
    import psutil

    procs = []
    for p in psutil.process_iter(["pid", "name", "cmdline", "memory_info"]):
        try:
            cmd = " ".join(p.info.get("cmdline") or [])
            name = (p.info.get("name") or "").lower()
            if "pc_activity_audit" in cmd.lower() or "pcactivityaudit" in name or "pcactivityaudit" in cmd.lower():
                rss_mb = round(p.info["memory_info"].rss / (1024 * 1024), 2)
                cpu_pct = p.cpu_percent(interval=0.3)
                procs.append({
                    "pid": p.info["pid"],
                    "name": p.info["name"],
                    "rss_mb": rss_mb,
                    "cpu_pct_sample": cpu_pct,
                })
        except Exception:
            pass

    env_vault = os.environ.get("PC_AUDIT_LIVE_VAULT_DIR", "").strip()
    vault_dir = Path(env_vault) if env_vault else (Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "PCActivityAudit" / "Vault")
    vault_info: Dict[str, Any] = {"exists": vault_dir.exists()}
    if vault_dir.exists():
        for fname in ("audit.db", "audit.db-wal", "audit.db-shm", "service.log"):
            fp = vault_dir / fname
            vault_info[fname] = fp.stat().st_size if fp.is_file() else 0

        frames_dir = vault_dir / "frames"
        cam_dir = vault_dir / "camera"
        f_cnt, f_bytes = 0, 0
        if frames_dir.is_dir():
            for root, _, files in os.walk(frames_dir):
                for fn in files:
                    f_cnt += 1
                    try:
                        f_bytes += (Path(root) / fn).stat().st_size
                    except OSError:
                        pass
        c_cnt, c_bytes = 0, 0
        if cam_dir.is_dir():
            for root, _, files in os.walk(cam_dir):
                for fn in files:
                    c_cnt += 1
                    try:
                        c_bytes += (Path(root) / fn).stat().st_size
                    except OSError:
                        pass
        vault_info["frames_count"] = f_cnt
        vault_info["frames_bytes"] = f_bytes
        vault_info["camera_count"] = c_cnt
        vault_info["camera_bytes"] = c_bytes

        db_fp = vault_dir / "audit.db"
        if db_fp.is_file():
            try:
                conn = sqlite3.connect(f"file:{db_fp}?mode=ro", uri=True, timeout=5.0)
                vault_info["user_version"] = conn.execute("PRAGMA user_version").fetchone()[0]
                vault_info["auto_vacuum"] = conn.execute("PRAGMA auto_vacuum").fetchone()[0]
                vault_info["journal_mode"] = conn.execute("PRAGMA journal_mode").fetchone()[0]
                counts = {}
                for tbl in ("window_spans", "events", "frames", "camera_photos", "meta"):
                    try:
                        counts[tbl] = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
                    except sqlite3.Error:
                        counts[tbl] = -1
                vault_info["table_counts"] = counts
                conn.close()
            except Exception as exc:
                vault_info["db_inspect_error"] = str(exc)

    return {
        "daemon_processes": procs,
        "live_vault_readonly": vault_info,
    }


def scan_codebase_pii_and_web() -> Dict[str, Any]:
    patterns = [
        r"D:\\Users\\",
        r"C:\\Users\\",
        r"18765",
    ]
    uname = os.environ.get("USERNAME", "").strip()
    if len(uname) >= 3:
        patterns.insert(0, re.escape(uname))
    regexes = {p: re.compile(p, re.IGNORECASE) for p in patterns}
    skip_dirs = {".git", "__pycache__", "tests", "scripts", "dist", "build", ".pytest_cache"}
    text_exts = {".py", ".bat", ".md", ".html", ".iss", ".spec", ".json", ".txt"}

    hits: Dict[str, int] = {p: 0 for p in patterns}
    files_with_hits: List[str] = []

    for root, dirs, files in os.walk(ROOT_DIR):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fn in files:
            fp = Path(root) / fn
            if fp.suffix.lower() not in text_exts:
                continue
            try:
                content = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            file_hit = False
            for p, rx in regexes.items():
                cnt = len(rx.findall(content))
                if cnt:
                    hits[p] += cnt
                    file_hit = True
            if file_hit:
                files_with_hits.append(str(fp.relative_to(ROOT_DIR)))

    return {
        "pii_pattern_hits": hits,
        "total_pii_hits": sum(hits.values()),
        "files_with_hits": sorted(files_with_hits),
        "web_server_py_exists": (ROOT_DIR / "web_server.py").exists(),
        "static_index_html_exists": (ROOT_DIR / "static" / "index.html").exists(),
    }


def bench_gui_if_available(tmp_dir: Path) -> Dict[str, Any]:
    gui_vault = tmp_dir / "gui_vault"
    gui_vault.mkdir(parents=True, exist_ok=True)
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    os.environ["PC_AUDIT_NO_AUTOSTART"] = "1"
    os.environ["PC_AUDIT_DATA_DIR"] = str(gui_vault)
    os.environ["PC_AUDIT_MIRROR_LOG"] = str(tmp_dir / "gui_mirror.log")
    os.environ["PC_AUDIT_MUTEX_NAME"] = f"Local\\PCActivityAuditBenchMutex_{os.getpid()}"
    os.environ["PC_AUDIT_PIPE_NAME"] = f"\\\\.\\pipe\\PCActivityAuditBenchPipe_{os.getpid()}"

    try:
        import config
        if hasattr(config, "reload_config"):
            config.reload_config()
        config.DATA_DIR = gui_vault
        config.FRAMES_DIR = gui_vault / "frames"
        config.CAMERA_DIR = gui_vault / "camera"
        config.DB_PATH = gui_vault / "audit.db"
        config.MIRROR_LOG_PATH = tmp_dir / "gui_mirror.log"

        from PySide6 import QtGui, QtWidgets  # type: ignore
        import gui_app  # type: ignore
        import vault_crypto
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        from PIL import Image
    except Exception as exc:
        return {"available": False, "reason": str(exc)}

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    t0 = time.perf_counter()
    win = gui_app.create_main_window() if hasattr(gui_app, "create_main_window") else None
    if win is not None:
        win.show()
        app.processEvents()
    startup_ms = (time.perf_counter() - t0) * 1000.0
    if win is not None:
        win.close()
        app.processEvents()

    # Measure decrypt-to-QPixmap render latency
    img = Image.new("RGB", (1920, 1080), (40, 80, 120))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    priv_raw, pub_raw = vault_crypto.generate_x25519_keypair()
    blob = vault_crypto.encrypt_frame_bytes(buf.getvalue(), X25519PublicKey.from_public_bytes(pub_raw))

    render_times: List[float] = []
    for _ in range(20):
        tr0 = time.perf_counter()
        jpg = vault_crypto.decrypt_frame_bytes(blob, priv_raw)
        pix = QtGui.QPixmap()
        pix.loadFromData(jpg, "JPG")
        assert not pix.isNull()
        render_times.append((time.perf_counter() - tr0) * 1000.0)

    return {
        "available": True,
        "cold_startup_offscreen_ms": round(startup_ms, 2),
        "decrypt_to_qpixmap_mean_ms": round(statistics.mean(render_times), 3),
        "decrypt_to_qpixmap_p95_ms": _percentile(render_times, 95),
    }


def run_phase(phase: str) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="pca_bench_") as td:
        tmp_dir = Path(td)
        results: Dict[str, Any] = {
            "phase": phase,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "python_version": sys.version.split()[0],
            "process_poll": bench_process_poll(ticks=10),
            "sqlite_concurrency": bench_sqlite_concurrency(tmp_dir, total_writes=200),
            "vault_crypto": bench_vault_crypto(iterations=50),
            "retention_scan": bench_retention_scan(tmp_dir, file_count=1000),
            "live_snapshot": snapshot_live_daemon_readonly(),
            "codebase_hygiene": scan_codebase_pii_and_web(),
        }
        if phase == "after":
            results["gui"] = bench_gui_if_available(tmp_dir)
        return results


def compare_reports(before_path: Path, after_path: Path) -> Dict[str, Any]:
    b = json.loads(before_path.read_text(encoding="utf-8"))
    a = json.loads(after_path.read_text(encoding="utf-8"))

    return {
        "process_poll_before_ms": b["process_poll"]["full_iter_mean_ms"],
        "process_poll_after_pid_diff_ms": a["process_poll"]["pid_diff_mean_ms"],
        "sqlite_write_errors_before": b["sqlite_concurrency"]["write_errors"],
        "sqlite_write_errors_after": a["sqlite_concurrency"]["write_errors"],
        "sqlite_write_p95_before_ms": b["sqlite_concurrency"]["write_p95_ms"],
        "sqlite_write_p95_after_ms": a["sqlite_concurrency"]["write_p95_ms"],
        "sqlite_wal_before_bytes": b["sqlite_concurrency"]["wal_bytes"],
        "sqlite_wal_after_bytes": a["sqlite_concurrency"]["wal_bytes"],
        "sqlite_wal_after_prune_bytes": a["sqlite_concurrency"].get("wal_bytes_after_prune"),
        "sqlite_ro_blocks_writes_before": b["sqlite_concurrency"]["readonly_blocks_writes"],
        "sqlite_ro_blocks_writes_after": a["sqlite_concurrency"]["readonly_blocks_writes"],
        "vault_crypto_encrypt_after_ms": a["vault_crypto"]["encrypt_mean_ms"],
        "vault_crypto_decrypt_after_ms": a["vault_crypto"]["decrypt_mean_ms"],
        "retention_1000_before_ms": b["retention_scan"]["enforce_retention_ms"],
        "retention_1000_after_ms": a["retention_scan"]["enforce_retention_ms"],
        "pii_hits_before": b["codebase_hygiene"]["total_pii_hits"],
        "pii_hits_after": a["codebase_hygiene"]["total_pii_hits"],
        "web_server_before": b["codebase_hygiene"]["web_server_py_exists"],
        "web_server_after": a["codebase_hygiene"]["web_server_py_exists"],
        "gui_after": a.get("gui", {}),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="PC Activity Audit empirical benchmark runner")
    parser.add_argument("--phase", choices=["before", "after"], help="Run benchmark phase")
    parser.add_argument("--out", type=Path, help="Output JSON path")
    parser.add_argument("--compare", nargs=2, type=Path, metavar=("BEFORE_JSON", "AFTER_JSON"))
    args = parser.parse_args()

    if args.compare:
        diff = compare_reports(args.compare[0], args.compare[1])
        print(json.dumps(diff, indent=2, ensure_ascii=False))
        return 0

    if not args.phase:
        parser.error("Specify --phase before|after or --compare")

    report = run_phase(args.phase)
    payload = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8")
        print(f"Wrote {args.phase} benchmark report to {args.out}")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
