"""Shared pytest fixtures for isolated PC Activity Audit testing.

All tests strictly isolate DATA_DIR, MIRROR_LOG_PATH, mutexes, and pipes to
pytest's tmp_path so any live user vault and running daemon are never touched.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
import uuid

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    vault_dir = tmp_path / "vault"
    mirror_dir = tmp_path / "mirror"
    vault_dir.mkdir(parents=True, exist_ok=True)
    mirror_dir.mkdir(parents=True, exist_ok=True)
    mirror_log = mirror_dir / "audit_mirror.log"

    uid = uuid.uuid4().hex[:8]
    monkeypatch.setenv("PC_AUDIT_DATA_DIR", str(vault_dir))
    monkeypatch.setenv("PC_AUDIT_MIRROR_LOG", str(mirror_log))
    monkeypatch.setenv("PC_AUDIT_MUTEX_NAME", f"Local\\PCActivityAuditTestMutex_{uid}")
    monkeypatch.setenv("PC_AUDIT_PIPE_NAME", f"\\\\.\\pipe\\PCActivityAuditTestPipe_{uid}")
    monkeypatch.setenv("PC_AUDIT_WATCH_PATHS", str(tmp_path / "watched"))

    import config
    if hasattr(config, "reload_config"):
        config.reload_config()

    monkeypatch.setattr(config, "DATA_DIR", vault_dir, raising=False)
    monkeypatch.setattr(config, "FRAMES_DIR", vault_dir / "frames", raising=False)
    monkeypatch.setattr(config, "CAMERA_DIR", vault_dir / "camera", raising=False)
    monkeypatch.setattr(config, "DB_PATH", vault_dir / "audit.db", raising=False)
    monkeypatch.setattr(config, "LOG_PATH", vault_dir / "service.log", raising=False)
    monkeypatch.setattr(config, "PID_FILE", vault_dir / "daemon.pid", raising=False)
    monkeypatch.setattr(config, "MIRROR_LOG_PATH", mirror_log, raising=False)

    import vault_crypto
    monkeypatch.setattr(vault_crypto, "PUB_KEY_PATH", vault_dir / "vault_pub.key", raising=False)

    import db as db_mod
    monkeypatch.setattr(db_mod, "_mirror_log", None, raising=False)

    assert config.DATA_DIR.resolve() == vault_dir.resolve()
    return vault_dir
