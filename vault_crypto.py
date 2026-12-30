"""Public-key Drop-Box Vault crypto engine (X25519 + HKDF-SHA256 + AES-256-GCM).

- collector.py only ever loads the 32-byte public key (vault_pub.key) to encrypt
  every screenshot frame in RAM directly to .jenc on disk.
- The 32-byte X25519 private key is NEVER stored in plaintext on disk. It is
  only decrypted into RAM for authenticated sessions.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import config
from security_acl import atomic_write_bytes

FRAME_MAGIC = b"JENC"
FRAME_VER = b"\x01"
HKDF_INFO = b"pc-activity-audit-frame-v1"


def get_pub_key_path() -> Path:
    """Resolve vault_pub.key path dynamically from current config (or monkeypatch)."""
    override = globals().get("PUB_KEY_PATH")
    if override is not None:
        return Path(override)
    return Path(config.DATA_DIR) / "vault_pub.key"


def __getattr__(name: str):
    if name == "PUB_KEY_PATH":
        return Path(config.DATA_DIR) / "vault_pub.key"
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def generate_x25519_keypair() -> Tuple[bytes, bytes]:
    """Return (priv_raw_32b, pub_raw_32b)."""
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_raw, pub_raw


def load_public_key(pub_path: Optional[Path] = None) -> Optional[X25519PublicKey]:
    p = Path(pub_path) if pub_path is not None else get_pub_key_path()
    if not p.is_file():
        return None
    try:
        raw = p.read_bytes()
        if len(raw) != 32:
            return None
        return X25519PublicKey.from_public_bytes(raw)
    except Exception:
        return None


def encrypt_frame_bytes(plaintext_jpg: bytes, pub_key: X25519PublicKey) -> bytes:
    """Encrypt JPEG bytes in RAM using ephemeral X25519 + AES-256-GCM (<0.5ms)."""
    eph_priv = X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared = eph_priv.exchange(pub_key)
    sym_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw,
        info=HKDF_INFO,
    ).derive(shared)
    nonce = os.urandom(12)
    header = FRAME_MAGIC + FRAME_VER + eph_pub_raw + nonce  # 4 + 1 + 32 + 12 = 49 bytes
    ct = AESGCM(sym_key).encrypt(nonce, plaintext_jpg, header)
    return header + ct


def decrypt_frame_bytes(blob: bytes, priv_raw: bytes) -> bytes:
    """Decrypt a .jenc frame blob in RAM using the 32-byte X25519 private key (~0.12ms)."""
    if len(blob) < 66 or blob[:4] != FRAME_MAGIC or blob[4:5] != FRAME_VER:
        raise ValueError("Invalid or unsupported .jenc frame header")
    eph_pub_raw = blob[5:37]
    nonce = blob[37:49]
    header = blob[:49]
    ct = blob[49:]

    priv = X25519PrivateKey.from_private_bytes(priv_raw)
    eph_pub = X25519PublicKey.from_public_bytes(eph_pub_raw)
    shared = priv.exchange(eph_pub)
    sym_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw,
        info=HKDF_INFO,
    ).derive(shared)
    return AESGCM(sym_key).decrypt(nonce, ct, header)


def migrate_plaintext_jpgs_to_jenc(
    db,
    pub_key: X25519PublicKey,
    frames_dir: Optional[Path] = None,
    batch_size: int = 50,
) -> int:
    """Encrypt any pre-existing plaintext .jpg frames on disk into .jenc atomically with batched DB commits."""
    root = Path(frames_dir) if frames_dir is not None else Path(config.FRAMES_DIR)
    rows = db.query_all("SELECT id, rel_path FROM frames WHERE rel_path LIKE '%.jpg'")
    migrated = 0
    pending_updates: List[Tuple[str, int, int]] = []
    pending_unlinks: List[Path] = []

    def _flush_batch() -> None:
        nonlocal migrated
        if not pending_updates:
            return
        with db._lock:
            db._conn.executemany(
                "UPDATE frames SET rel_path = ?, size_bytes = ? WHERE id = ?",
                pending_updates,
            )
            db._conn.commit()
        for src_p in pending_unlinks:
            try:
                src_p.unlink(missing_ok=True)
            except OSError:
                pass
        migrated += len(pending_updates)
        pending_updates.clear()
        pending_unlinks.clear()

    for r in rows:
        rel = r["rel_path"]
        src = root / rel
        if not src.is_file():
            continue
        try:
            jpg_bytes = src.read_bytes()
            enc_bytes = encrypt_frame_bytes(jpg_bytes, pub_key)
            new_rel = rel[:-4] + ".jenc"
            dst = root / new_rel
            atomic_write_bytes(dst, enc_bytes)
            pending_updates.append((new_rel, len(enc_bytes), r["id"]))
            pending_unlinks.append(src)
            if len(pending_updates) >= batch_size:
                _flush_batch()
        except Exception:
            continue

    _flush_batch()
    return migrated
