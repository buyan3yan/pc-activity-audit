"""Black-box tests for X25519 + HKDF-SHA256 + AES-256-GCM vault cryptography."""
from __future__ import annotations

import io
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from PIL import Image
import pytest

import db as db_mod
import vault_crypto


def _make_sample_jpeg() -> bytes:
    img = Image.new("RGB", (64, 48), (18, 92, 160))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    return buf.getvalue()


def test_keypair_generation_unique_and_32_bytes():
    priv1, pub1 = vault_crypto.generate_x25519_keypair()
    priv2, pub2 = vault_crypto.generate_x25519_keypair()
    assert len(priv1) == 32
    assert len(pub1) == 32
    assert priv1 != priv2
    assert pub1 != pub2


def test_encrypt_decrypt_roundtrip_and_ephemeral_nonce():
    priv_raw, pub_raw = vault_crypto.generate_x25519_keypair()
    pub_key = X25519PublicKey.from_public_bytes(pub_raw)
    jpg = _make_sample_jpeg()

    blob1 = vault_crypto.encrypt_frame_bytes(jpg, pub_key)
    blob2 = vault_crypto.encrypt_frame_bytes(jpg, pub_key)

    assert blob1.startswith(b"JENC\x01")
    assert blob1 != blob2  # ephemeral key & nonce differ
    assert jpg not in blob1

    assert vault_crypto.decrypt_frame_bytes(blob1, priv_raw) == jpg
    assert vault_crypto.decrypt_frame_bytes(blob2, priv_raw) == jpg


@pytest.mark.parametrize("tamper_offset", [0, 4, 10, 40, -1])
def test_tampered_jenc_fails_decryption(tamper_offset: int):
    priv_raw, pub_raw = vault_crypto.generate_x25519_keypair()
    pub_key = X25519PublicKey.from_public_bytes(pub_raw)
    blob = bytearray(vault_crypto.encrypt_frame_bytes(_make_sample_jpeg(), pub_key))
    blob[tamper_offset] ^= 0xFF

    with pytest.raises((ValueError, InvalidTag)):
        vault_crypto.decrypt_frame_bytes(bytes(blob), priv_raw)


def test_wrong_private_key_and_truncated_blob_rejected():
    priv1, pub1 = vault_crypto.generate_x25519_keypair()
    priv2, _ = vault_crypto.generate_x25519_keypair()
    blob = vault_crypto.encrypt_frame_bytes(_make_sample_jpeg(), X25519PublicKey.from_public_bytes(pub1))

    with pytest.raises(InvalidTag):
        vault_crypto.decrypt_frame_bytes(blob, priv2)

    with pytest.raises(ValueError):
        vault_crypto.decrypt_frame_bytes(b"JENC\x01short", priv1)


def test_load_public_key_validation(tmp_path: Path):
    missing = tmp_path / "missing.key"
    assert vault_crypto.load_public_key(missing) is None

    bad = tmp_path / "bad.key"
    bad.write_bytes(b"too-short")
    assert vault_crypto.load_public_key(bad) is None

    _, pub_raw = vault_crypto.generate_x25519_keypair()
    good = tmp_path / "vault_pub.key"
    good.write_bytes(pub_raw)
    loaded = vault_crypto.load_public_key(good)
    assert isinstance(loaded, X25519PublicKey)


def test_migrate_plaintext_jpgs_to_jenc(isolated_env: Path):
    priv_raw, pub_raw = vault_crypto.generate_x25519_keypair()
    pub_key = X25519PublicKey.from_public_bytes(pub_raw)
    frames_dir = isolated_env / "frames"
    rel = "2026-12-30/10/101500_123.jpg"
    src = frames_dir / rel
    src.parent.mkdir(parents=True, exist_ok=True)
    jpg = _make_sample_jpeg()
    src.write_bytes(jpg)

    audit_db = db_mod.AuditDB(isolated_env / "audit.db")
    try:
        audit_db.insert_frame(
            ts=1767089700.0,
            day="2026-12-30",
            hour="10",
            rel_path=rel,
            size_bytes=len(jpg),
            width=64,
            height=48,
            exe_name="test.exe",
            window_title="Test",
            trigger="change",
        )
        migrated = vault_crypto.migrate_plaintext_jpgs_to_jenc(audit_db, pub_key, frames_dir=frames_dir)
        assert migrated == 1
        assert not src.exists()
        jenc_path = frames_dir / "2026-12-30/10/101500_123.jenc"
        assert jenc_path.is_file()
        assert vault_crypto.decrypt_frame_bytes(jenc_path.read_bytes(), priv_raw) == jpg
        row = audit_db.query_one("SELECT rel_path, size_bytes FROM frames")
        assert row is not None
        assert row["rel_path"].endswith(".jenc")
        assert row["size_bytes"] == jenc_path.stat().st_size
    finally:
        audit_db.close()
