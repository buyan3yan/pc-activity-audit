"""Black-box tests for Two-Tier Vault authentication, DPAPI PIN fuse, and lockouts."""
from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
import pytest

import auth
import vault_crypto

STRONG_MASTER = "TestMasterKey!2026#Vault"
ALT_MASTER = "RotatedMasterKey!9876#Vault"


@pytest.mark.parametrize(
    "master,pin",
    [
        ("short", "2580"),
        ("12345678901", "2580"),
        (STRONG_MASTER, "123"),
        (STRONG_MASTER, "12345"),
        (STRONG_MASTER, "abcd"),
    ],
)
def test_setup_vault_rejects_invalid_inputs(isolated_env: Path, master: str, pin: str):
    vault = auth.TwoTierVaultAuth(isolated_env)
    ok, msg, priv = vault.setup_vault(master, pin)
    assert not ok
    assert priv is None
    assert not vault.is_initialized()


def test_setup_and_pin_login_and_5_fail_fuse(isolated_env: Path):
    vault = auth.TwoTierVaultAuth(isolated_env)
    ok, _, priv_setup = vault.setup_vault(STRONG_MASTER, "2580")
    assert ok and priv_setup is not None and len(priv_setup) == 32
    assert vault.is_initialized()
    assert vault.is_pin_armed()

    # Re-setup must fail
    ok2, _, _ = vault.setup_vault(STRONG_MASTER, "1111")
    assert not ok2

    # Valid PIN unlocks exact same priv key and matches public key
    ok, _, priv_pin, wiped = vault.login_with_pin("2580")
    assert ok and not wiped and priv_pin == priv_setup

    pub = vault_crypto.load_public_key(isolated_env / "vault_pub.key")
    assert isinstance(pub, X25519PublicKey)
    blob = vault_crypto.encrypt_frame_bytes(b"secret-jpeg-bytes", pub)
    assert vault_crypto.decrypt_frame_bytes(blob, priv_pin) == b"secret-jpeg-bytes"

    # 4 wrong attempts keep PIN armed, 5th wipes DPAPI cache
    for i in range(4):
        ok, _, _, wiped = vault.login_with_pin("9999")
        assert not ok and not wiped
        assert vault.is_pin_armed()

    ok, _, _, wiped = vault.login_with_pin("9999")
    assert not ok and wiped
    assert not vault.is_pin_armed()
    assert not vault.pin_cache_path.exists()

    # Even correct PIN now fails until Master Key re-arms
    ok, _, _, _ = vault.login_with_pin("2580")
    assert not ok

    # Master Key unlocks and re-arms new PIN
    ok, _, priv_mk, wait = vault.login_with_master(STRONG_MASTER, new_pin="4321")
    assert ok and wait == 0 and priv_mk == priv_setup
    assert vault.is_pin_armed()
    ok, _, priv_new_pin, _ = vault.login_with_pin("4321")
    assert ok and priv_new_pin == priv_setup


def test_pin_v2_anti_tamper_fails_counter(isolated_env: Path):
    vault = auth.TwoTierVaultAuth(isolated_env)
    ok, _, _ = vault.setup_vault(STRONG_MASTER, "1357")
    assert ok

    meta = json.loads(vault.pin_meta_path.read_text(encoding="utf-8"))
    if int(meta.get("version", 1)) < 2:
        pytest.skip("Pre-M1 v1 PIN metadata does not yet bind fail counter inside DPAPI")

    # 3 wrong attempts -> reset json fails to 0 on disk -> 2 more wrong attempts must STILL trip fuse (3+2=5)
    for _ in range(3):
        ok, _, _, wiped = vault.login_with_pin("0000")
        assert not ok and not wiped

    tampered = json.loads(vault.pin_meta_path.read_text(encoding="utf-8"))
    tampered["fails"] = 0
    vault.pin_meta_path.write_text(json.dumps(tampered), encoding="utf-8")

    ok, _, _, wiped4 = vault.login_with_pin("0000")
    assert not ok and not wiped4
    ok, _, _, wiped5 = vault.login_with_pin("0000")
    assert not ok and wiped5
    assert not vault.is_pin_armed()


def test_master_lockout_and_key_rotation_preserves_priv(isolated_env: Path):
    vault = auth.TwoTierVaultAuth(isolated_env)
    ok, _, priv_orig = vault.setup_vault(STRONG_MASTER, "2468")
    assert ok and priv_orig is not None

    # 5 wrong master keys trigger lockout
    for i in range(4):
        ok, _, _, wait = vault.login_with_master("WrongMasterKey_123")
        assert not ok and wait == 0
    ok, _, _, wait = vault.login_with_master("WrongMasterKey_123")
    assert not ok and wait > 0

    # Even right key is blocked during active lockout
    ok, _, _, wait2 = vault.login_with_master(STRONG_MASTER)
    assert not ok and wait2 > 0

    # Bypass lockout timer for rotation test
    vault._master_locked_until = 0.0
    ok, _, priv_rot = vault.change_master_key(STRONG_MASTER, ALT_MASTER, new_pin="8642")
    assert ok and priv_rot == priv_orig

    # Old master fails, new master & new PIN succeed
    ok, _, _, _ = vault.login_with_master(STRONG_MASTER)
    assert not ok
    ok, _, priv_new, _ = vault.login_with_master(ALT_MASTER)
    assert ok and priv_new == priv_orig
    ok, _, priv_pin, _ = vault.login_with_pin("8642")
    assert ok and priv_pin == priv_orig


def test_sessions_ttl_and_deep_lock(isolated_env: Path, monkeypatch: pytest.MonkeyPatch):
    vault = auth.TwoTierVaultAuth(isolated_env)
    _, _, priv = vault.setup_vault(STRONG_MASTER, "1122")
    assert priv is not None

    now = [1000.0]
    monkeypatch.setattr(auth.time, "time", lambda: now[0])

    tok = vault.create_session(priv)
    assert vault.validate_session(tok)
    assert vault.get_session_priv(tok) == priv

    # Advance 10 min (sliding refresh keeps alive)
    now[0] += 600.0
    assert vault.get_session_priv(tok) == priv

    # Advance past 15-min idle TTL
    now[0] += auth.SESSION_TTL_SEC + 5.0
    assert not vault.validate_session(tok)
    assert vault.get_session_priv(tok) is None

    # Deep lock wipes sessions AND DPAPI PIN cache
    tok2 = vault.create_session(priv)
    assert vault.validate_session(tok2)
    vault.deep_lock()
    assert not vault.validate_session(tok2)
    assert not vault.is_pin_armed()
