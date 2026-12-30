"""Two-Tier Vault Authentication:
- Tier 1 (Master Key, >= 12 chars): PBKDF2-HMAC-SHA256 (600,000 iters) + AES-256-GCM
  protects the X25519 private key at rest (offline brute-force resistant).
- Tier 2 (4-Digit Quick PIN): Bound via Windows DPAPI (CryptProtectData) + PIN AES-GCM
  for fast daily viewing; 5 consecutive wrong PINs WIPE the DPAPI cache and require
  the Long Master Key to re-arm. PIN fail count is sealed inside the DPAPI blob (PV2)
  to prevent tampering with plaintext JSON counters.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import struct
import threading
import time
from typing import Dict, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import win32crypt

import config
from security_acl import (
    atomic_write_bytes,
    atomic_write_text,
    harden_private_dir,
    harden_private_file,
)
from vault_crypto import generate_x25519_keypair

MASTER_PBKDF2_ITERS = 600_000
PIN_PBKDF2_ITERS = 200_000
SESSION_TTL_SEC = 15 * 60  # 15 minutes sliding idle timeout
MAX_PIN_FAILS = 5
MAX_MASTER_FAILS = 5
MASTER_LOCKOUT_SEC = 60
PIN_RE = re.compile(r"^\d{4}$")
PIN_V2_MAGIC = b"PV2"
_MIN_CRYPTO_BLOB_LEN = 16 + 12 + 48  # salt + nonce + 32B key + 16B GCM tag = 76 bytes


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _derive_key(secret: str, salt: bytes, iters: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iters, dklen=32)


class TwoTierVaultAuth:
    def __init__(self, data_dir: Optional[Path] = None):
        self.data_dir = Path(data_dir) if data_dir is not None else Path(config.DATA_DIR)
        self.pub_path = self.data_dir / "vault_pub.key"
        self.master_path = self.data_dir / "vault_master.json"
        self.pin_meta_path = self.data_dir / "vault_pin.json"
        self.pin_cache_path = self.data_dir / "vault_pin_cache.bin"
        self.db_path = self.data_dir / "audit.db"
        self._lock = threading.RLock()
        # token -> (last_active_ts, priv_raw_32b)
        self._sessions: Dict[str, Tuple[float, bytes]] = {}
        init_fails, init_locked_until = self._load_master_state()
        self._master_fails: int = init_fails
        self._master_locked_until: float = init_locked_until

    def _get_db_meta(self, key: str, default: str = "") -> str:
        if not self.db_path.is_file():
            return default
        conn = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=5.0)
            conn.execute("PRAGMA busy_timeout = 15000;")
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return str(row[0]) if row else default
        except Exception:
            return default
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _set_db_meta(self, key: str, value: str) -> None:
        if not self.db_path.is_file():
            return
        conn = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0)
            conn.execute("PRAGMA busy_timeout = 15000;")
            conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            conn.commit()
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _read_master_doc(self) -> Optional[dict]:
        if not self.master_path.is_file():
            return None
        try:
            doc = json.loads(self.master_path.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) else None
        except Exception:
            return None

    def _update_master_doc_fields(self, **updates) -> None:
        doc = self._read_master_doc()
        if doc is None:
            return
        changed = False
        for k, v in updates.items():
            if doc.get(k) != v:
                doc[k] = v
                changed = True
        if changed:
            try:
                atomic_write_text(self.master_path, json.dumps(doc, indent=2))
                harden_private_file(self.master_path, hidden=False)
            except Exception:
                pass

    def _load_master_state(self) -> Tuple[int, float]:
        db_locked = 0.0
        raw_db = self._get_db_meta("master_locked_until", "0")
        try:
            db_locked = float(raw_db or 0.0)
        except Exception:
            db_locked = 0.0

        doc = self._read_master_doc() or {}
        try:
            doc_locked = float(doc.get("master_locked_until", 0.0) or 0.0)
        except Exception:
            doc_locked = 0.0

        locked_until = max(db_locked, doc_locked)
        if locked_until > time.time():
            return 0, locked_until

        try:
            fails = int(doc.get("master_fails", 0) or 0)
        except Exception:
            fails = 0
        return max(0, min(MAX_MASTER_FAILS - 1, fails)), 0.0

    def is_initialized(self) -> bool:
        return self.master_path.is_file() and self.pub_path.is_file()

    def is_pin_armed(self) -> bool:
        return self.pin_meta_path.is_file() and self.pin_cache_path.is_file()

    def _wrap_priv_with_master(self, priv_raw: bytes, master_key: str) -> dict:
        salt = os.urandom(16)
        nonce = os.urandom(12)
        mk = _derive_key(master_key, salt, MASTER_PBKDF2_ITERS)
        ct = AESGCM(mk).encrypt(nonce, priv_raw, b"vault-master-v1")
        return {
            "version": 1,
            "algo": "pbkdf2_sha256_aes256gcm",
            "iters": MASTER_PBKDF2_ITERS,
            "salt": _b64e(salt),
            "nonce": _b64e(nonce),
            "wrapped_priv": _b64e(ct),
            "pin_v2_enforced": True,
            "master_locked_until": 0.0,
            "master_fails": 0,
            "updated_at": time.time(),
        }

    def _unwrap_priv_with_master(self, master_key: str) -> Optional[bytes]:
        if not self.master_path.is_file():
            return None
        try:
            data = json.loads(self.master_path.read_text(encoding="utf-8"))
            salt = _b64d(data["salt"])
            nonce = _b64d(data["nonce"])
            ct = _b64d(data["wrapped_priv"])
            iters = int(data.get("iters", MASTER_PBKDF2_ITERS))
            mk = _derive_key(master_key, salt, iters)
            return AESGCM(mk).decrypt(nonce, ct, b"vault-master-v1")
        except Exception:
            return None

    def _write_dpapi_v2_blob(self, fails: int, crypto_blob: bytes) -> None:
        v2_inner = PIN_V2_MAGIC + struct.pack("B", max(0, min(255, int(fails)))) + crypto_blob
        dpapi_blob = win32crypt.CryptProtectData(
            v2_inner, "PCActivityAuditVaultPIN", None, None, None, 0
        )
        atomic_write_bytes(self.pin_cache_path, dpapi_blob)
        harden_private_file(self.pin_cache_path, hidden=False)

    def _arm_pin_cache_locked(self, priv_raw: bytes, pin: str) -> None:
        """Double-wrap priv_raw with PIN AES-GCM + PV2 fail counter + Windows DPAPI."""
        verify_salt = os.urandom(16)
        verify_hash = _derive_key(pin, verify_salt, PIN_PBKDF2_ITERS)
        wrap_salt = os.urandom(16)
        wrap_nonce = os.urandom(12)
        wrap_key = _derive_key(pin, wrap_salt, PIN_PBKDF2_ITERS)
        inner_ct = AESGCM(wrap_key).encrypt(wrap_nonce, priv_raw, b"vault-pin-v1")

        crypto_blob = wrap_salt + wrap_nonce + inner_ct  # 16 + 12 + 48 = 76 bytes
        self._write_dpapi_v2_blob(0, crypto_blob)

        meta = {
            "version": 2,
            "iters": PIN_PBKDF2_ITERS,
            "salt": _b64e(verify_salt),
            "hash": _b64e(verify_hash),
            "fails": 0,
            "updated_at": time.time(),
        }
        atomic_write_text(self.pin_meta_path, json.dumps(meta, indent=2))
        harden_private_file(self.pin_meta_path, hidden=False)
        self._set_db_meta("pin_v2_enforced", "1")
        self._update_master_doc_fields(pin_v2_enforced=True)

    def _wipe_pin_cache_locked(self) -> None:
        try:
            if self.pin_cache_path.is_file():
                self.pin_cache_path.unlink()
        except Exception:
            pass

    def setup_vault(self, master_key: str, pin: str) -> Tuple[bool, str, Optional[bytes]]:
        """First-time initialization: generate X25519 keypair, lock with Master Key, arm 4-digit PIN."""
        if len(master_key) < 12:
            return False, "主密钥长度不得少于 12 位，建议使用随机生成的 24 位密钥并妥善保存", None
        if not PIN_RE.match(pin):
            return False, "快捷 PIN 码须为 4 位数字", None

        with self._lock:
            if self.is_initialized():
                return False, "加密保险箱已初始化，请使用主密钥或快捷 PIN 解锁", None
            harden_private_dir(self.data_dir, hidden_system=False)
            priv_raw, pub_raw = generate_x25519_keypair()
            atomic_write_bytes(self.pub_path, pub_raw)
            harden_private_file(self.pub_path, hidden=False)

            master_doc = self._wrap_priv_with_master(priv_raw, master_key)
            atomic_write_text(self.master_path, json.dumps(master_doc, indent=2))
            harden_private_file(self.master_path, hidden=False)

            self._arm_pin_cache_locked(priv_raw, pin)
            # Clean legacy v1 single-password file if present
            legacy = self.data_dir / "auth.json"
            if legacy.is_file():
                legacy.unlink(missing_ok=True)
            return True, "ok", priv_raw

    def login_with_pin(self, pin: str) -> Tuple[bool, str, Optional[bytes], bool]:
        """Returns (ok, msg, priv_raw, pin_was_wiped)."""
        if not PIN_RE.match(pin):
            return False, "请输入 4 位数字快捷 PIN 码", None, False

        with self._lock:
            if not self.is_initialized():
                return False, "保险箱尚未初始化", None, False
            if not self.is_pin_armed():
                return False, "快捷 PIN 解锁已锁定，请使用主密钥解锁", None, False

            try:
                meta = json.loads(self.pin_meta_path.read_text(encoding="utf-8"))
                salt = _b64d(meta["salt"])
                expected = _b64d(meta["hash"])
                iters = int(meta.get("iters", PIN_PBKDF2_ITERS))
                json_fails = int(meta.get("fails", 0))
                pin_version = int(meta.get("version", 1))
            except Exception:
                self._wipe_pin_cache_locked()
                return False, "快捷 PIN 状态异常，请使用主密钥解锁", None, True

            master_doc = self._read_master_doc() or {}
            pin_v2_enforced = (
                (pin_version >= 2)
                or (self._get_db_meta("pin_v2_enforced", "0") == "1")
                or bool(master_doc.get("pin_v2_enforced", False))
            )

            # Unprotect DPAPI cache first so tampered/downgraded cache is caught immediately
            try:
                dpapi_blob = self.pin_cache_path.read_bytes()
                _, inner_blob = win32crypt.CryptUnprotectData(dpapi_blob, None, None, None, 0)
            except Exception:
                self._wipe_pin_cache_locked()
                return False, "系统凭据保护已失效（可能已更改 Windows 登录密码），请使用主密钥重新激活", None, True

            is_v2_blob = (
                len(inner_blob) >= len(PIN_V2_MAGIC) + 1 + _MIN_CRYPTO_BLOB_LEN
                and inner_blob[:3] == PIN_V2_MAGIC
            )
            if is_v2_blob:
                dpapi_fails = int(inner_blob[3])
                crypto_blob = inner_blob[4:]
            else:
                if pin_v2_enforced or len(inner_blob) < _MIN_CRYPTO_BLOB_LEN:
                    self._wipe_pin_cache_locked()
                    return False, "检测到快捷 PIN 缓存异常或版本不匹配，请使用主密钥解锁以恢复保护", None, True
                dpapi_fails = 0
                crypto_blob = inner_blob

            fails = max(json_fails, dpapi_fails)
            if fails >= MAX_PIN_FAILS:
                self._wipe_pin_cache_locked()
                meta["fails"] = fails
                atomic_write_text(self.pin_meta_path, json.dumps(meta, indent=2))
                return (
                    False,
                    f"快捷 PIN 连续输错 {MAX_PIN_FAILS} 次，已触发安全锁定并清除快捷缓存，请使用主密钥解锁",
                    None,
                    True,
                )

            actual = _derive_key(pin, salt, iters)
            if not hmac.compare_digest(actual, expected):
                fails += 1
                meta["fails"] = fails
                meta["version"] = 2 if (is_v2_blob or pin_v2_enforced) else pin_version
                if fails >= MAX_PIN_FAILS:
                    self._wipe_pin_cache_locked()
                    atomic_write_text(self.pin_meta_path, json.dumps(meta, indent=2))
                    return (
                        False,
                        f"快捷 PIN 连续输错 {MAX_PIN_FAILS} 次，已触发安全锁定并清除快捷缓存，请使用主密钥解锁",
                        None,
                        True,
                    )
                try:
                    self._write_dpapi_v2_blob(fails, crypto_blob)
                    meta["version"] = 2
                except Exception:
                    self._wipe_pin_cache_locked()
                    return False, "快捷 PIN 状态更新失败，请使用主密钥解锁", None, True
                atomic_write_text(self.pin_meta_path, json.dumps(meta, indent=2))
                rem = MAX_PIN_FAILS - fails
                return False, f"快捷 PIN 错误，还可尝试 {rem} 次", None, False

            # PIN matched: unwrap inner PIN AES-GCM
            try:
                wrap_salt = crypto_blob[:16]
                wrap_nonce = crypto_blob[16:28]
                inner_ct = crypto_blob[28:]
                wrap_key = _derive_key(pin, wrap_salt, iters)
                priv_raw = AESGCM(wrap_key).decrypt(wrap_nonce, inner_ct, b"vault-pin-v1")
            except Exception:
                self._wipe_pin_cache_locked()
                return False, "系统凭据保护已失效（可能已更改 Windows 登录密码），请使用主密钥重新激活", None, True

            # Reset fail counter / upgrade to v2 on success
            if fails != 0 or not is_v2_blob or pin_version < 2:
                meta["fails"] = 0
                meta["version"] = 2
                meta["updated_at"] = time.time()
                self._write_dpapi_v2_blob(0, crypto_blob)
                atomic_write_text(self.pin_meta_path, json.dumps(meta, indent=2))
                self._set_db_meta("pin_v2_enforced", "1")
                self._update_master_doc_fields(pin_v2_enforced=True)
            return True, "ok", priv_raw, False

    def login_with_master(self, master_key: str, new_pin: Optional[str] = None) -> Tuple[bool, str, Optional[bytes], int]:
        """Unlock with Long Master Key (and optionally re-arm or reset 4-digit PIN)."""
        now = time.time()
        with self._lock:
            if now < self._master_locked_until:
                wait = int(self._master_locked_until - now) + 1
                return False, f"主密钥错误次数过多，请在 {wait} 秒后重试", None, wait
            if not self.is_initialized():
                return False, "保险箱尚未初始化", None, 0
            if new_pin is not None and new_pin != "" and not PIN_RE.match(new_pin):
                return False, "新快捷 PIN 码须为 4 位数字", None, 0

            priv_raw = self._unwrap_priv_with_master(master_key)
            if priv_raw is None:
                self._master_fails += 1
                if self._master_fails >= MAX_MASTER_FAILS:
                    self._master_locked_until = now + MASTER_LOCKOUT_SEC
                    self._master_fails = 0
                    self._set_db_meta("master_locked_until", str(self._master_locked_until))
                    self._update_master_doc_fields(
                        master_locked_until=self._master_locked_until,
                        master_fails=0,
                    )
                    return (
                        False,
                        f"主密钥连续输错 {MAX_MASTER_FAILS} 次，已锁定 {MASTER_LOCKOUT_SEC} 秒并记录安全事件",
                        None,
                        MASTER_LOCKOUT_SEC,
                    )
                self._update_master_doc_fields(master_fails=self._master_fails)
                rem = MAX_MASTER_FAILS - self._master_fails
                return False, f"主密钥错误，还可尝试 {rem} 次", None, 0

            self._master_fails = 0
            self._master_locked_until = 0.0
            self._set_db_meta("master_locked_until", "0")
            self._update_master_doc_fields(master_locked_until=0.0, master_fails=0)
            if new_pin:
                self._arm_pin_cache_locked(priv_raw, new_pin)
            return True, "ok", priv_raw, 0

    def change_pin(self, master_key: str, new_pin: str) -> Tuple[bool, str, Optional[bytes]]:
        if not PIN_RE.match(new_pin):
            return False, "新快捷 PIN 码须为 4 位数字", None
        ok, msg, priv_raw, _ = self.login_with_master(master_key, new_pin=new_pin)
        if not ok or priv_raw is None:
            return False, msg, None
        return True, "ok", priv_raw

    def change_master_key(self, old_master: str, new_master: str, new_pin: Optional[str] = None) -> Tuple[bool, str, Optional[bytes]]:
        if len(new_master) < 12:
            return False, "新主密钥长度不得少于 12 位", None
        if new_pin and not PIN_RE.match(new_pin):
            return False, "新快捷 PIN 码须为 4 位数字", None
        with self._lock:
            priv_raw = self._unwrap_priv_with_master(old_master)
            if priv_raw is None:
                return False, "原主密钥验证失败", None
            master_doc = self._wrap_priv_with_master(priv_raw, new_master)
            atomic_write_text(self.master_path, json.dumps(master_doc, indent=2))
            harden_private_file(self.master_path, hidden=False)
            if new_pin:
                self._arm_pin_cache_locked(priv_raw, new_pin)
            self._sessions.clear()
            return True, "ok", priv_raw

    def create_session(self, priv_raw: bytes) -> str:
        tok = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[tok] = (time.time(), priv_raw)
        return tok

    def get_session_priv(self, token: Optional[str]) -> Optional[bytes]:
        if not token:
            return None
        now = time.time()
        with self._lock:
            entry = self._sessions.get(token)
            if entry is None:
                return None
            ts, priv_raw = entry
            if now - ts > SESSION_TTL_SEC:
                self._sessions.pop(token, None)
                return None
            self._sessions[token] = (now, priv_raw)
            return priv_raw

    def validate_session(self, token: Optional[str]) -> bool:
        return self.get_session_priv(token) is not None

    def revoke_session(self, token: Optional[str]) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def deep_lock(self) -> None:
        """Clear ALL active RAM sessions AND wipe DPAPI 4-digit PIN cache (Master Key required next)."""
        with self._lock:
            self._sessions.clear()
            self._wipe_pin_cache_locked()
