"""Clean-room builder for PCActivityAudit-Setup-v3.0.0.exe & PCActivityAudit-Upgrade-v3.0.0.exe.

Stages only clean runtime product files into a neutral build root (D:\\_pca_build\\src),
builds --onedir shared-_internal binaries via D:\\_pca_build\\venv\\Scripts\\pyinstaller.exe,
and packages BOTH:
  1. dist\\PCActivityAudit-Setup-v<ver>.exe    (self-contained full installer + in-place upgrade)
  2. dist\\PCActivityAudit-Upgrade-v<ver>.exe  (lightweight ~8-12 MB v2->v3 upgrader with SHA-256 backup & rollback)
  3. dist\\SHA256SUMS.txt                      (unified SHA-256 checksums for all release executables)
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import time

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BUILD_ROOT = Path(r"D:\_pca_build")
DEFAULT_VERSION = "3.0.0"

COMPLIANCE_DOC_FILES = [
    "LICENSE",
    "THIRD_PARTY_LICENSES.md",
    "SAFETY_AND_LEGAL_NOTICE.md",
]

PRODUCT_TOP_FILES = [
    "auth.py",
    "camera_audit.py",
    "collector.py",
    "config.py",
    "db.py",
    "device_audit.py",
    "gui_app.py",
    "ipc.py",
    "migration.py",
    "retention.py",
    "security_acl.py",
    "vault_crypto.py",
    "win_events.py",
    "win_hook.py",
]

FORBIDDEN_STAGE_NAMES = {
    "web_server.py",
    "static",
    "tests",
    "scripts",
    "packaging",
    "__pycache__",
    ".git",
    ".pytest_cache",
    "dist",
    "build",
    "audit.db",
    "audit.db-wal",
    "audit.db-shm",
    "audit_mirror.log",
    "service.log",
    "daemon.pid",
    "vault_master.json",
    "vault_pin.json",
    "vault_pin_cache.bin",
    "vault_pub.key",
}


def find_iscc() -> Path:
    candidates = [
        Path(r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"),
        Path(r"C:\Program Files\Inno Setup 6\ISCC.exe"),
    ]
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        candidates.append(Path(local_app) / "Programs" / "Inno Setup 6" / "ISCC.exe")
    which_iscc = shutil.which("ISCC.exe")
    if which_iscc:
        candidates.append(Path(which_iscc))
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "Inno Setup 6 ISCC.exe not found in Program Files, %LOCALAPPDATA%\\Programs\\Inno Setup 6, or PATH."
    )


def _ignore_non_product(_dirpath: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        low = name.lower()
        if low in FORBIDDEN_STAGE_NAMES or low.endswith((".pyc", ".pyo", ".jenc", ".jpg", ".jpeg", ".log", ".db")):
            ignored.add(name)
    return ignored


def stage_clean_source(stage_src: Path) -> list[Path]:
    if stage_src.exists():
        shutil.rmtree(stage_src)
    stage_src.mkdir(parents=True, exist_ok=True)

    staged: list[Path] = []
    for rel in PRODUCT_TOP_FILES:
        src = PROJECT_ROOT / rel
        if not src.is_file():
            raise FileNotFoundError(f"Required product module missing: {src}")
        dst = stage_src / rel
        shutil.copy2(src, dst)
        staged.append(dst)

    gui_src = PROJECT_ROOT / "gui"
    if not gui_src.is_dir():
        raise FileNotFoundError(f"Required gui package missing: {gui_src}")
    gui_dst = stage_src / "gui"
    shutil.copytree(gui_src, gui_dst, ignore=_ignore_non_product)
    for p in sorted(gui_dst.rglob("*")):
        if p.is_file():
            staged.append(p)

    spec_src = PROJECT_ROOT / "packaging" / "pc_audit.spec"
    spec_dst = stage_src / "pc_audit.spec"
    shutil.copy2(spec_src, spec_dst)
    staged.append(spec_dst)

    return staged


def purge_stale_venv_pycache(build_root: Path) -> int:
    """Remove any __pycache__ inside build_root/python or build_root/venv whose .pyc embeds user paths."""
    purged = 0
    markers: list[bytes] = [b"c:\\users\\", b"d:\\users\\"]
    user_name = os.environ.get("USERNAME", "").strip()
    if len(user_name) >= 3:
        markers.append(user_name.lower().encode("utf-8", errors="ignore"))
    user_prof = os.environ.get("USERPROFILE", "").strip()
    if user_prof:
        markers.append(user_prof.lower().encode("utf-8", errors="ignore"))
    markers = [m for m in markers if m]
    for sub in ("python", "venv"):
        root = build_root / sub
        if not root.is_dir():
            continue
        for pyc in root.rglob("*.pyc"):
            try:
                raw = pyc.read_bytes().lower()
            except OSError:
                continue
            if any(m in raw for m in markers):
                try:
                    pyc.unlink()
                    purged += 1
                except OSError:
                    pass
    return purged


def ensure_iss_utf8_bom(iss_path: Path) -> None:
    raw = iss_path.read_bytes()
    if not raw.startswith(b"\xef\xbb\xbf"):
        iss_path.write_bytes(b"\xef\xbb\xbf" + raw)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def stage_upgrade_payload(built_app_dir: Path, upgrade_stage_dir: Path) -> list[str]:
    """Copy updated executables, compliance docs, and base_library.zip (skipping unchanged Qt6/Python DLLs)."""
    if upgrade_stage_dir.exists():
        shutil.rmtree(upgrade_stage_dir)
    upgrade_stage_dir.mkdir(parents=True, exist_ok=True)

    included: list[str] = []
    for top_name in (
        "PCActivityAudit.exe",
        "PCActivityAuditCollector.exe",
        *COMPLIANCE_DOC_FILES,
    ):
        src = built_app_dir / top_name
        if src.is_file():
            shutil.copy2(src, upgrade_stage_dir / top_name)
            included.append(top_name)

    # Always include _internal\base_library.zip so any new stdlib import works seamlessly over v2 runtime
    base_lib = built_app_dir / "_internal" / "base_library.zip"
    if base_lib.is_file():
        dst_internal = upgrade_stage_dir / "_internal"
        dst_internal.mkdir(parents=True, exist_ok=True)
        shutil.copy2(base_lib, dst_internal / "base_library.zip")
        included.append("_internal/base_library.zip")

    return included


def build_all(build_root: Path, app_version: str = DEFAULT_VERSION) -> dict[str, object]:
    t0 = time.monotonic()
    venv_dir = build_root / "venv"
    pyinstaller_exe = venv_dir / "Scripts" / "pyinstaller.exe"
    venv_python = venv_dir / "Scripts" / "python.exe"
    if not pyinstaller_exe.is_file():
        raise FileNotFoundError(f"PyInstaller executable not found: {pyinstaller_exe}")
    if not venv_python.is_file():
        raise FileNotFoundError(f"Build venv python not found: {venv_python}")

    chk = subprocess.run(
        [str(venv_python), "-B", "-c", "import PySide6.QtWidgets, PySide6.QtSvg; print(PySide6.__version__)"],
        capture_output=True,
        text=True,
    )
    if chk.returncode != 0:
        raise RuntimeError(f"PySide6-Essentials check failed in {venv_python}:\n{chk.stderr}")
    pyside_ver = chk.stdout.strip()

    iscc_exe = find_iscc()

    stage_src = build_root / "src"
    work_dir = build_root / "build"
    pyi_dist_dir = build_root / "dist"
    inno_stage_dir = build_root / "inno_stage"
    upgrade_stage_dir = build_root / "inno_upgrade_stage"
    ws_dist_dir = PROJECT_ROOT / "dist"

    for d in (work_dir, pyi_dist_dir, inno_stage_dir, upgrade_stage_dir):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    staged_files = stage_clean_source(stage_src)
    purged_pycs = purge_stale_venv_pycache(build_root)

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PCA_STAGE_SRC"] = str(stage_src)

    pyi_cmd = [
        str(pyinstaller_exe),
        "--noconfirm",
        "--clean",
        "--distpath",
        str(pyi_dist_dir),
        "--workpath",
        str(work_dir),
        str(stage_src / "pc_audit.spec"),
    ]
    print(f"[build] Running PyInstaller ({pyside_ver}): {' '.join(pyi_cmd)}")
    pyi_res = subprocess.run(pyi_cmd, cwd=str(stage_src), env=env)
    if pyi_res.returncode != 0:
        raise RuntimeError(f"PyInstaller failed with exit code {pyi_res.returncode}")

    built_app_dir = pyi_dist_dir / "PCActivityAudit"
    if not (built_app_dir / "PCActivityAudit.exe").is_file() or not (
        built_app_dir / "PCActivityAuditCollector.exe"
    ).is_file():
        raise FileNotFoundError(f"Expected binaries missing under {built_app_dir}")

    for doc_name in COMPLIANCE_DOC_FILES:
        doc_src = PROJECT_ROOT / doc_name
        if doc_src.is_file():
            shutil.copy2(doc_src, built_app_dir / doc_name)

    inno_app_dir = inno_stage_dir / "PCActivityAudit"
    shutil.copytree(built_app_dir, inno_app_dir)

    upgrade_files = stage_upgrade_payload(built_app_dir, upgrade_stage_dir)

    ws_dist_dir.mkdir(parents=True, exist_ok=True)
    ws_app_dir = ws_dist_dir / "PCActivityAudit"
    if ws_app_dir.exists():
        shutil.rmtree(ws_app_dir)
    shutil.copytree(built_app_dir, ws_app_dir)

    # 1. Build Full Self-Contained Installer
    setup_base = f"PCActivityAudit-Setup-v{app_version}"
    setup_out = ws_dist_dir / f"{setup_base}.exe"
    if setup_out.exists():
        setup_out.unlink()

    iss_path = PROJECT_ROOT / "packaging" / "installer.iss"
    ensure_iss_utf8_bom(iss_path)
    iscc_setup_cmd = [
        str(iscc_exe),
        f"/DStagingDir={inno_app_dir}",
        f"/DOutputDir={ws_dist_dir}",
        f"/DOutputBaseFilename={setup_base}",
        f"/DAppVersion={app_version}",
        str(iss_path),
    ]
    print(f"[build] Running Inno Setup (Full Installer): {' '.join(iscc_setup_cmd)}")
    res1 = subprocess.run(iscc_setup_cmd, cwd=str(PROJECT_ROOT / "packaging"))
    if res1.returncode != 0 or not setup_out.is_file():
        raise RuntimeError(f"ISCC.exe failed for full installer (rc={res1.returncode})")

    # 2. Build Lightweight Upgrade Package (~7-10 MB)
    upg_base = f"PCActivityAudit-Upgrade-v{app_version}"
    upg_out = ws_dist_dir / f"{upg_base}.exe"
    if upg_out.exists():
        upg_out.unlink()

    upg_iss_path = PROJECT_ROOT / "packaging" / "upgrader.iss"
    ensure_iss_utf8_bom(upg_iss_path)
    iscc_upg_cmd = [
        str(iscc_exe),
        f"/DUpgradeStagingDir={upgrade_stage_dir}",
        f"/DOutputDir={ws_dist_dir}",
        f"/DOutputBaseFilename={upg_base}",
        f"/DAppVersion={app_version}",
        str(upg_iss_path),
    ]
    print(f"[build] Running Inno Setup (Lightweight Upgrader): {' '.join(iscc_upg_cmd)}")
    res2 = subprocess.run(iscc_upg_cmd, cwd=str(PROJECT_ROOT / "packaging"))
    if res2.returncode != 0 or not upg_out.is_file():
        raise RuntimeError(f"ISCC.exe failed for upgrader (rc={res2.returncode})")

    # 3. Unified SHA256SUMS.txt covering both executables
    setup_sha = _sha256_file(setup_out)
    upg_sha = _sha256_file(upg_out)
    sha_file = ws_dist_dir / "SHA256SUMS.txt"
    sha_file.write_text(
        f"{setup_sha}  {setup_out.name}\n"
        f"{upg_sha}  {upg_out.name}\n",
        encoding="utf-8",
    )

    elapsed = round(time.monotonic() - t0, 2)
    payload_bytes = sum(p.stat().st_size for p in built_app_dir.rglob("*") if p.is_file())
    summary = {
        "version": app_version,
        "pyside6_version": pyside_ver,
        "staged_source_files": len(staged_files),
        "purged_stale_pycs": purged_pycs,
        "upgrade_included_files": upgrade_files,
        "dist_app_dir": str(ws_app_dir),
        "inno_stage_dir": str(inno_stage_dir),
        "upgrade_stage_dir": str(upgrade_stage_dir),
        "installer_exe": str(setup_out),
        "installer_size_mb": round(setup_out.stat().st_size / (1024 * 1024), 2),
        "installer_sha256": setup_sha,
        "upgrader_exe": str(upg_out),
        "upgrader_size_mb": round(upg_out.stat().st_size / (1024 * 1024), 2),
        "upgrader_sha256": upg_sha,
        "sha256sums_file": str(sha_file),
        "onedir_payload_mb": round(payload_bytes / (1024 * 1024), 2),
        "elapsed_sec": elapsed,
    }
    print("[build] Summary:", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build PC Activity Audit v3 full installer & lightweight upgrader.")
    parser.add_argument("--build-root", type=Path, default=DEFAULT_BUILD_ROOT)
    parser.add_argument("--version", default=DEFAULT_VERSION)
    args = parser.parse_args(argv)
    build_all(args.build_root, app_version=args.version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
