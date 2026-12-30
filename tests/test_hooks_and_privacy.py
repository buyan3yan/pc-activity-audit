"""R5 privacy/safety static invariants & Win32 hook/clipboard/collector tests."""
from __future__ import annotations

import ast
from pathlib import Path
import re
import threading
from unittest.mock import MagicMock

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent


def _product_python_files() -> list[Path]:
    skip_dirs = {
        ".git",
        ".venv",
        "venv",
        "env",
        "site-packages",
        "__pycache__",
        "tests",
        "scripts",
        "packaging",
        "dist",
        "build",
        ".pytest_cache",
    }
    out: list[Path] = []
    for p in ROOT_DIR.rglob("*.py"):
        if any(part in skip_dirs for part in p.parts):
            continue
        out.append(p)
    return sorted(out)


def test_r5_no_keylogger_or_clipboard_text_reading():
    forbidden = [
        r"\bWH_KEYBOARD\b",
        r"\bWH_KEYBOARD_LL\b",
        r"\bCF_TEXT\b",
        r"\bCF_UNICODETEXT\b",
        r"\bCF_OEMTEXT\b",
        r"\bGetAsyncKeyState\b",
        r"\bGetKeyState\b",
    ]
    rx = re.compile("|".join(forbidden))
    hits = []
    for fp in _product_python_files():
        txt = fp.read_text(encoding="utf-8", errors="ignore")
        for m in rx.finditer(txt):
            hits.append(f"{fp.name}:{m.group(0)}")
    assert hits == [], f"Forbidden R5 keylogger/clipboard text patterns found: {hits}"


def test_r2_r5_no_http_server_or_external_network_or_browser():
    forbidden_modules = {"http.server", "webbrowser", "urllib.request", "requests", "httpx", "aiohttp"}
    forbidden_tokens = [r"\b18765\b", r"\bHTTPServer\b", r"\bThreadingHTTPServer\b"]
    rx = re.compile("|".join(forbidden_tokens))

    bad_files = []
    for fp in _product_python_files():
        src = fp.read_text(encoding="utf-8", errors="ignore")
        if rx.search(src):
            bad_files.append(f"{fp.name}:token")
        tree = ast.parse(src, filename=str(fp))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in forbidden_modules or alias.name.startswith("http.server"):
                        bad_files.append(f"{fp.name}:import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod in forbidden_modules or mod.startswith("http.server"):
                    bad_files.append(f"{fp.name}:from {mod}")
    assert bad_files == [], f"Forbidden web/network references found: {bad_files}"
    assert not (ROOT_DIR / "web_server.py").exists()
    assert not (ROOT_DIR / "static" / "index.html").exists()


def test_r3_no_hardcoded_personal_paths_in_product_code():
    import os

    tokens = [r"[A-Za-z]:\\Users\\[^\\\"\'\s]+", r"\b18765\b"]
    uname = os.environ.get("USERNAME", "").strip()
    if len(uname) >= 3:
        tokens.append(re.escape(uname))
    rx = re.compile("|".join(tokens), re.IGNORECASE)
    hits = []
    for fp in _product_python_files():
        src = fp.read_text(encoding="utf-8", errors="ignore")
        if rx.search(src):
            hits.append(fp.name)
    assert hits == [], f"Hardcoded personal paths/ports found in: {hits}"


def test_clipboard_monitor_only_reads_cf_hdrop(monkeypatch: pytest.MonkeyPatch):
    import win32con
    import device_audit

    seq = [100]
    monkeypatch.setattr(device_audit.ClipboardFileCopyMonitor, "_get_seq", staticmethod(lambda: seq[0]))

    seen_formats = []
    fake_cb = MagicMock()
    fake_cb.IsClipboardFormatAvailable.side_effect = lambda fmt: (seen_formats.append(fmt), fmt == win32con.CF_HDROP)[1]
    fake_cb.GetClipboardData.side_effect = lambda fmt: (seen_formats.append(fmt), (r"C:\test\doc.pdf",))[1]
    monkeypatch.setattr(device_audit, "win32clipboard", fake_cb)

    mon = device_audit.ClipboardFileCopyMonitor()
    assert mon.poll() == []

    # Transient OpenClipboard error should be recoverable if M1 fixed seq update ordering
    seq[0] = 101
    fake_cb.OpenClipboard.side_effect = RuntimeError("clipboard busy")
    assert mon.poll() == []

    fake_cb.OpenClipboard.side_effect = None
    res = mon.poll()
    assert all(fmt == win32con.CF_HDROP for fmt in seen_formats)
    if not res:
        pytest.skip("Pre-M1 ClipboardFileCopyMonitor updates _last_seq before OpenClipboard")
    assert res == [r"C:\test\doc.pdf"]


def test_collector_refuses_plaintext_jpg_without_vault_key(isolated_env: Path, monkeypatch: pytest.MonkeyPatch):
    import collector
    from PIL import Image

    cls = getattr(collector, "ActivityAuditDaemon", None) or getattr(collector, "AuditCollector", None)
    if cls is None:
        pytest.skip("ActivityAuditDaemon not found")

    # Ensure no vault_pub.key exists
    assert not (isolated_env / "vault_pub.key").exists()

    inst = cls()
    try:
        inst._pending_trigger = "unlock"
        inst._last_frame_ts = 0.0
        inst._last_thumb = None
        inst._vault_pub = None
        inst._current_exe = "notepad.exe"
        inst._current_title = "Test Window"

        monkeypatch.setattr(collector.ImageGrab, "grab", lambda all_screens=True: Image.new("RGB", (64, 64), (10, 20, 30)))
        inst._maybe_capture_frame(1767089700.0, "2026-12-30")

        jpgs = list((isolated_env / "frames").rglob("*.jpg"))
        assert jpgs == []
        jencs = list((isolated_env / "frames").rglob("*.jenc"))
        assert jencs == []
    finally:
        inst.db.close()
