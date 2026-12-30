"""Zero-PII and zero-user-data verifier for staged source, PyInstaller dist, PYZ bytecode, Inno stage, and Setup.exe."""
from __future__ import annotations

import argparse
import fnmatch
import marshal
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import types
from typing import Iterable, List, Tuple

FORBIDDEN_STRINGS_BASE = [
    "D:\\Users\\",
    "C:\\Users\\",
    "18765",
]

FORBIDDEN_FILE_PATTERNS = [
    "*.jenc",
    "*.jpg",
    "*.jpeg",
    "vault_master.json",
    "vault_pin.json",
    "vault_pin_cache.bin",
    "vault_pub.key",
    "audit.db",
    "audit.db-wal",
    "audit.db-shm",
    "audit_mirror.log",
    "service.log",
    "daemon.pid",
    "web_server.py",
]

FORBIDDEN_WEB_COMPONENTS = [
    "qtwebengine",
    "qt6webengine",
    "web_server",
    "http.server",
]


def build_forbidden_strings(extra: Iterable[str] = ()) -> List[str]:
    items = list(FORBIDDEN_STRINGS_BASE)
    user_name = os.environ.get("USERNAME", "").strip()
    if len(user_name) >= 3:
        items.append(user_name)
    user_domain = os.environ.get("USERDOMAIN", "").strip()
    if len(user_domain) >= 3:
        items.append(f"{user_domain}\\")
    user_profile = os.environ.get("USERPROFILE", "").strip()
    if user_profile:
        items.append(user_profile)
    for x in extra:
        xs = str(x).strip()
        if xs:
            items.append(xs)
    seen = set()
    out: List[str] = []
    for item in items:
        low = item.lower()
        if low not in seen:
            seen.add(low)
            out.append(item)
    return out


def build_byte_patterns(strings: List[str]) -> List[Tuple[str, bytes]]:
    pats: List[Tuple[str, bytes]] = []
    for s in strings:
        pats.append((f"ascii:{s}", s.lower().encode("ascii", errors="ignore")))
        pats.append((f"utf16le:{s}", s.lower().encode("utf-16le", errors="ignore")))
    return [(lbl, b) for lbl, b in pats if b]


_UPSTREAM_CI_CUSERS_PREFIXES = (
    b"c:\\users\\qt\\work\\",
    b"c:\\users\\runneradmin\\.cargo\\",
)
_CUSERS_ASCII_RX = re.compile(rb"c:\\users\\[^\x00\r\n\"']{1,80}", re.IGNORECASE)


def _scan_bytes_chunked(path: Path, patterns: List[Tuple[str, bytes]], stats: dict) -> Tuple[int, List[str]]:
    max_len = max((len(p) for _, p in patterns), default=1)
    chunk_size = 4 * 1024 * 1024
    total_bytes = 0
    hits: List[str] = []
    overlap = b""
    is_vendor_bin = path.suffix.lower() in {".dll", ".pyd"}

    with path.open("rb") as fp:
        while True:
            raw = fp.read(chunk_size)
            if not raw:
                break
            total_bytes += len(raw)
            buf = overlap + raw.lower()
            for lbl, pat in patterns:
                if pat not in buf:
                    continue
                if lbl == "ascii:C:\\Users\\" and is_vendor_bin:
                    # Verify every C:\Users\ match inside third-party DLL/PYD is solely an upstream CI path
                    all_ci = True
                    for m in _CUSERS_ASCII_RX.finditer(buf):
                        val = m.group(0)
                        if any(val.startswith(pref) for pref in _UPSTREAM_CI_CUSERS_PREFIXES):
                            stats["upstream_ci_pdb_hits"] += 1
                        else:
                            all_ci = False
                            hits.append(f"{path}: matched {lbl} -> {val.decode('latin1', errors='replace')}")
                    if not all_ci:
                        continue
                else:
                    hits.append(f"{path}: matched {lbl}")
            overlap = raw[-(max_len - 1) :].lower() if max_len > 1 else b""

    return total_bytes, hits


def _is_forbidden_filename(path: Path) -> bool:
    name_low = path.name.lower()
    for pat in FORBIDDEN_FILE_PATTERNS:
        if fnmatch.fnmatch(name_low, pat.lower()):
            return True
    parts_low = [p.lower() for p in path.parts]
    if "static" in parts_low and name_low == "index.html":
        return True
    for wc in FORBIDDEN_WEB_COMPONENTS:
        if wc in name_low:
            return True
    return False


def _scan_directory(
    root: Path,
    label: str,
    patterns: List[Tuple[str, bytes]],
    stats: dict,
    pii_hits: List[str],
    file_hits: List[str],
) -> None:
    if not root.exists():
        raise FileNotFoundError(f"[{label}] Path does not exist: {root}")

    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        stats["files_scanned"] += 1
        if _is_forbidden_filename(p):
            file_hits.append(f"[{label}] Forbidden file: {p}")
        nbytes, hits = _scan_bytes_chunked(p, patterns, stats)
        stats["bytes_scanned"] += nbytes
        for h in hits:
            pii_hits.append(f"[{label}] {h}")


def _walk_code_object(
    co: types.CodeType,
    mod_name: str,
    forbidden_low: List[str],
    stats: dict,
    hits: List[str],
) -> None:
    stats["code_objects_scanned"] += 1
    fname = co.co_filename or ""
    fname_low = fname.lower()
    for f in forbidden_low:
        if f in fname_low:
            hits.append(f"PYZ({mod_name}) co_filename={fname!r} matched {f!r}")

    for c in co.co_consts:
        if isinstance(c, types.CodeType):
            _walk_code_object(c, mod_name, forbidden_low, stats, hits)
        elif isinstance(c, str):
            c_low = c.lower()
            for f in forbidden_low:
                if f in c_low:
                    hits.append(f"PYZ({mod_name}) str const={c[:120]!r} matched {f!r}")
        elif isinstance(c, bytes):
            c_low = c.lower()
            for f in forbidden_low:
                fb = f.encode("utf-8", errors="ignore")
                if fb and fb in c_low:
                    hits.append(f"PYZ({mod_name}) bytes const matched {f!r}")


def _scan_pyinstaller_exe(
    exe_path: Path,
    forbidden_strings: List[str],
    stats: dict,
    pii_hits: List[str],
    file_hits: List[str],
) -> None:
    from PyInstaller.archive.readers import (
        CArchiveReader,
        PKG_ITEM_PYMODULE,
        PKG_ITEM_PYPACKAGE,
        PKG_ITEM_PYSOURCE,
        PKG_ITEM_PYZ,
    )

    forbidden_low = [s.lower() for s in forbidden_strings]
    carch = CArchiveReader(str(exe_path))

    for name, entry in carch.toc.items():
        stats["carchive_entries"] += 1
        name_low = str(name).lower()
        for wc in FORBIDDEN_WEB_COMPONENTS:
            if wc in name_low:
                file_hits.append(f"[{exe_path.name}] Forbidden CArchive entry: {name}")
        for f in forbidden_low:
            if f in name_low:
                pii_hits.append(f"[{exe_path.name}] CArchive entry name matched {f!r}: {name}")

        _offset, _dlen, _ulen, _comp, typecode = entry
        if typecode == PKG_ITEM_PYZ:
            pyz = carch.open_embedded_archive(name)
            for mod_name in sorted(pyz.toc.keys()):
                stats["pyz_modules_scanned"] += 1
                mod_low = str(mod_name).lower()
                for wc in FORBIDDEN_WEB_COMPONENTS:
                    if wc in mod_low:
                        file_hits.append(f"[{exe_path.name}:{name}] Forbidden PYZ module: {mod_name}")
                try:
                    obj = pyz.extract(mod_name)
                except Exception as exc:
                    pii_hits.append(f"[{exe_path.name}:{name}] Failed to extract PYZ module {mod_name}: {exc}")
                    continue
                if isinstance(obj, types.CodeType):
                    _walk_code_object(obj, f"{exe_path.name}:{mod_name}", forbidden_low, stats, pii_hits)
        elif typecode in (PKG_ITEM_PYSOURCE, PKG_ITEM_PYMODULE, PKG_ITEM_PYPACKAGE):
            try:
                raw = carch.extract(name)
                if typecode == PKG_ITEM_PYSOURCE:
                    txt = raw.decode("utf-8", errors="ignore").lower()
                    for f in forbidden_low:
                        if f in txt:
                            pii_hits.append(f"[{exe_path.name}] script {name} matched {f!r}")
                else:
                    # Bootloader .pyc may start with 16-byte header
                    co = None
                    for off in (16, 12, 8, 0):
                        try:
                            co = marshal.loads(raw[off:])
                            break
                        except Exception:
                            continue
                    if isinstance(co, types.CodeType):
                        _walk_code_object(co, f"{exe_path.name}:{name}", forbidden_low, stats, pii_hits)
            except Exception:
                pass


def _scan_innounp_if_available(
    installer_exe: Path,
    patterns: List[Tuple[str, bytes]],
    stats: dict,
    pii_hits: List[str],
    file_hits: List[str],
) -> bool:
    innounp = shutil.which("innounp") or shutil.which("innounp.exe")
    if not innounp:
        return False
    with tempfile.TemporaryDirectory(prefix="pca_innounp_") as td:
        res = subprocess.run(
            [innounp, "-x", "-y", f"-d{td}", str(installer_exe)],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            _scan_directory(Path(td), "innounp-unpacked", patterns, stats, pii_hits, file_hits)
            return True
    return False


def _scan_repo_tree(
    repo_dir: Path,
    extra_forbidden: Iterable[str],
    stats: dict,
    pii_hits: List[str],
    file_hits: List[str],
) -> None:
    """Scan open-source repository tree (excluding dist/build/caches) for personal PII or forbidden files."""
    if not repo_dir.is_dir():
        raise FileNotFoundError(f"[repo] Directory does not exist: {repo_dir}")

    skip_dirs = {".git", "__pycache__", ".pytest_cache", "dist", "build"}
    personal_tokens: List[str] = []
    uname = os.environ.get("USERNAME", "").strip()
    if len(uname) >= 3:
        personal_tokens.append(uname)
    udom = os.environ.get("USERDOMAIN", "").strip()
    if len(udom) >= 3:
        personal_tokens.append(f"{udom}\\")
    uprof = os.environ.get("USERPROFILE", "").strip()
    if uprof:
        personal_tokens.append(uprof)
    for x in extra_forbidden:
        xs = str(x).strip()
        if xs:
            personal_tokens.append(xs)

    personal_low = list(dict.fromkeys(t.lower() for t in personal_tokens if t))
    abs_user_rx = re.compile(r"[A-Za-z]:\\Users\\([A-Za-z0-9._-]+)", re.IGNORECASE)
    allowed_user_placeholders = {"user", "username", "qt", "runneradmin", "public", "default"}
    email_rx = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    allowed_email_domains = ("users.noreply.github.com", "example.com", "gnu.org", "fsf.org", "qt.io")

    for p in sorted(repo_dir.rglob("*")):
        if not p.is_file():
            continue
        if any(part in skip_dirs for part in p.relative_to(repo_dir).parts):
            continue
        stats["files_scanned"] += 1
        rel = p.relative_to(repo_dir)
        if _is_forbidden_filename(p):
            file_hits.append(f"[repo] Forbidden file: {rel}")
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        stats["bytes_scanned"] += len(raw)
        txt = raw.decode("utf-8", errors="ignore")
        txt_low = txt.lower()
        for tok in personal_low:
            if tok in txt_low:
                pii_hits.append(f"[repo] {rel}: matched personal token {tok!r}")
        for m in abs_user_rx.finditer(txt):
            acct = m.group(1).lower()
            if acct not in allowed_user_placeholders:
                pii_hits.append(f"[repo] {rel}: matched absolute user path {m.group(0)!r}")
        for m in email_rx.finditer(txt):
            addr = m.group(0).lower()
            if not any(addr.endswith("@" + d) or addr.endswith("." + d) for d in allowed_email_domains):
                pii_hits.append(f"[repo] {rel}: matched email {addr!r}")


def verify_all(
    stage_dir: Path | None,
    dist_dir: Path | None,
    inno_stage_dir: Path | None,
    installer_exe: Path | None,
    upgrader_exe: Path | None = None,
    repo_dir: Path | None = None,
    extra_forbidden: Iterable[str] = (),
) -> dict:
    forbidden_strings = build_forbidden_strings(extra_forbidden)
    patterns = build_byte_patterns(forbidden_strings)

    stats = {
        "files_scanned": 0,
        "bytes_scanned": 0,
        "carchive_entries": 0,
        "pyz_modules_scanned": 0,
        "code_objects_scanned": 0,
        "upstream_ci_pdb_hits": 0,
        "innounp_used": False,
        "forbidden_strings": forbidden_strings,
    }
    pii_hits: List[str] = []
    file_hits: List[str] = []

    if repo_dir is not None:
        _scan_repo_tree(repo_dir, extra_forbidden, stats, pii_hits, file_hits)

    if stage_dir is not None:
        _scan_directory(stage_dir, "stage", patterns, stats, pii_hits, file_hits)

    if inno_stage_dir is not None:
        _scan_directory(inno_stage_dir, "inno-stage", patterns, stats, pii_hits, file_hits)

    if dist_dir is not None:
        app_dir = dist_dir / "PCActivityAudit"
        scan_dist_target = app_dir if app_dir.is_dir() else dist_dir
        _scan_directory(scan_dist_target, "dist", patterns, stats, pii_hits, file_hits)
        for exe_name in ("PCActivityAudit.exe", "PCActivityAuditCollector.exe"):
            exe_p = scan_dist_target / exe_name
            if not exe_p.is_file():
                raise FileNotFoundError(f"Expected dist executable missing: {exe_p}")
            _scan_pyinstaller_exe(exe_p, forbidden_strings, stats, pii_hits, file_hits)

    if installer_exe is not None:
        if not installer_exe.is_file():
            raise FileNotFoundError(f"Installer executable missing: {installer_exe}")
        stats["files_scanned"] += 1
        nbytes, hits = _scan_bytes_chunked(installer_exe, patterns, stats)
        stats["bytes_scanned"] += nbytes
        for h in hits:
            pii_hits.append(f"[installer-exe] {h}")
        stats["innounp_used"] = _scan_innounp_if_available(installer_exe, patterns, stats, pii_hits, file_hits)

    if upgrader_exe is not None:
        if not upgrader_exe.is_file():
            raise FileNotFoundError(f"Upgrader executable missing: {upgrader_exe}")
        stats["files_scanned"] += 1
        nbytes, hits = _scan_bytes_chunked(upgrader_exe, patterns, stats)
        stats["bytes_scanned"] += nbytes
        for h in hits:
            pii_hits.append(f"[upgrader-exe] {h}")
        _scan_innounp_if_available(upgrader_exe, patterns, stats, pii_hits, file_hits)

    result = {
        **stats,
        "pii_hit_count": len(pii_hits),
        "forbidden_file_hit_count": len(file_hits),
        "pii_hits": pii_hits[:50],
        "file_hits": file_hits[:50],
    }
    return result


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify zero PII and zero user data in packaged artifacts.")
    parser.add_argument("--stage", type=Path, default=Path(r"D:\_pca_build\src"))
    parser.add_argument("--dist", type=Path, default=Path("dist"))
    parser.add_argument("--inno-stage", type=Path, default=Path(r"D:\_pca_build\inno_stage"))
    parser.add_argument("--installer", type=Path, default=Path(r"dist\PCActivityAudit-Setup-v3.0.0.exe"))
    parser.add_argument("--upgrader", type=Path, default=None, help="Optional lightweight upgrader executable to scan.")
    parser.add_argument("--check-repo", type=Path, default=None, help="Also scan repository text tree for personal PII.")
    parser.add_argument("--extra-forbidden", action="append", default=[], help="Additional forbidden token(s) to scan.")
    args = parser.parse_args(argv)

    res = verify_all(
        args.stage,
        args.dist,
        args.inno_stage,
        args.installer,
        upgrader_exe=args.upgrader,
        repo_dir=args.check_repo,
        extra_forbidden=args.extra_forbidden,
    )
    print(
        "[verify_zero_pii] "
        f"files={res['files_scanned']} "
        f"bytes={res['bytes_scanned']} "
        f"carchive_entries={res['carchive_entries']} "
        f"pyz_modules={res['pyz_modules_scanned']} "
        f"code_objects={res['code_objects_scanned']} "
        f"upstream_ci_pdb_paths={res['upstream_ci_pdb_hits']} "
        f"innounp={res['innounp_used']} "
        f"pii_hits={res['pii_hit_count']} "
        f"file_hits={res['forbidden_file_hit_count']}"
    )
    if res["pii_hit_count"] > 0 or res["forbidden_file_hit_count"] > 0:
        for h in res["pii_hits"]:
            print("  PII HIT:", h)
        for h in res["file_hits"]:
            print("  FILE HIT:", h)
        return 1
    print("[verify_zero_pii] PASS: 0 PII hits, 0 forbidden files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
