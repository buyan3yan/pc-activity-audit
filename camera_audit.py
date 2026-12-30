"""Zero-dependency Windows Media Foundation webcam capture with RAM-only Drop-Box Vault encryption.

Features:
- Uses native Windows mfplat/mf/mfreadwrite (zero extra RAM, no OpenCV dependency).
- Explicitly selects RGB webcam and avoids IR/Depth cameras.
- Non-intrusively checks Windows ConsentStore to skip when another app (WeChat/Zoom/OBS) is using the camera.
- Performs ~0.6s auto-exposure warm-up, captures 1 crisp 720p frame, and immediately releases hardware (< 1s LED).
- Encrypts JPEG bytes purely in RAM with X25519 + AES-256-GCM (.jenc); NEVER writes plaintext face photos to disk.
"""
from __future__ import annotations

import ctypes
from ctypes import POINTER, byref, c_int32, c_int64, c_long, c_ubyte, c_uint32, c_uint64, c_void_p, c_wchar_p, wintypes
import datetime
import io
import logging
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Dict, Optional, Tuple
import winreg

from PIL import Image, ImageStat

import config
from db import AuditDB
from security_acl import atomic_write_bytes
from vault_crypto import encrypt_frame_bytes, load_public_key

logger = logging.getLogger("audit.camera")

_ole32 = ctypes.windll.ole32
_mfplat = ctypes.windll.mfplat
_mf = ctypes.windll.mf
_mfreadwrite = ctypes.windll.mfreadwrite


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", c_ubyte * 8),
    ]

    @classmethod
    def from_str(cls, s: str) -> "_GUID":
        g = cls()
        _ole32.CLSIDFromString(s, byref(g))
        return g


_MF_VERSION = 0x00020070
_MF_FIRST_VIDEO_STREAM = 0xFFFFFFFC

_MF_DEVSOURCE_ATTR_SOURCE_TYPE = _GUID.from_str("{c60ac5fe-252a-478f-a0ef-bc8fa5f7cad3}")
_MF_DEVSOURCE_ATTR_VIDCAP = _GUID.from_str("{8ac3587a-4ae7-42d8-99e0-0a6013eef90f}")
_MF_DEVSOURCE_ATTR_FRIENDLY_NAME = _GUID.from_str("{60d0e559-52f8-4fa2-bbce-acdb34a8ec01}")
_IID_IMFMediaSource = _GUID.from_str("{279a808d-aec7-40c8-9c6b-a6b492c78a66}")
_MF_SR_ENABLE_VP = _GUID.from_str("{fb394f3d-ccf1-42ee-bbb3-f9b845d5681d}")
_MF_MT_MAJOR_TYPE = _GUID.from_str("{48eba18e-f8c9-4687-bf11-0a74c9f96a8f}")
_MF_MT_SUBTYPE = _GUID.from_str("{f7e34c9a-42e8-4714-b74b-cb29d72c35e5}")
_MF_MT_FRAME_SIZE = _GUID.from_str("{1652c33d-d6b2-4012-b834-72030849a37d}")
_MF_MT_DEFAULT_STRIDE = _GUID.from_str("{644b4e48-1e02-4516-b0eb-c01ca9d49ac6}")
_MFMediaType_Video = _GUID.from_str("{73646976-0000-0010-8000-00aa00389b71}")
_MFVideoFormat_RGB32 = _GUID.from_str("{00000016-0000-0010-8000-00aa00389b71}")


def _vtbl(ptr: c_void_p, idx: int, restype, *argtypes):
    v = ctypes.cast(ptr, POINTER(POINTER(c_void_p))).contents
    return ctypes.WINFUNCTYPE(restype, c_void_p, *argtypes)(v[idx])


def _com_release(ptr: c_void_p) -> None:
    if ptr and ptr.value:
        try:
            _vtbl(ptr, 2, c_uint32)(ptr)
        except Exception:
            pass
        ptr.value = None


def list_active_webcam_apps() -> list[str]:
    """Return apps currently holding the webcam according to Windows ConsentStore."""
    root_path = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"
    busy: list[str] = []
    own_exe = Path(sys.executable).name.lower()
    ignored_names = {
        "python.exe",
        "pythonw.exe",
        "pcactivityaudit.exe",
        "pcactivityauditcollector.exe",
    }
    if own_exe:
        ignored_names.add(own_exe)

    def _scan(reg_path: str) -> None:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path) as k:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(k, i)
                        i += 1
                    except OSError:
                        break
                    if sub == "NonPackaged":
                        _scan(reg_path + "\\" + sub)
                        continue
                    try:
                        with winreg.OpenKey(k, sub) as sk:
                            start = winreg.QueryValueEx(sk, "LastUsedTimeStart")[0]
                            stop = winreg.QueryValueEx(sk, "LastUsedTimeStop")[0]
                            if start and stop == 0:
                                normalized = sub.replace("#", "\\")
                                low_name = os.path.basename(normalized).lower()
                                low_full = normalized.lower()
                                if low_name in ignored_names or any(ig in low_full for ig in ignored_names):
                                    continue
                                busy.append(normalized)
                    except OSError:
                        pass
        except OSError:
            pass

    _scan(root_path)
    return busy


def capture_webcam_pil_frame(max_width: int = config.CAMERA_MAX_WIDTH) -> Tuple[Optional[Image.Image], str]:
    """Open RGB webcam via Windows Media Foundation, warm up AE, capture 1 PIL RGB image, and release immediately.

    Returns (pil_image_or_None, info_or_error_message).
    """
    co_inited = False
    mf_started = False
    attrs = c_void_p()
    sr_attrs = c_void_p()
    mtype = c_void_p()
    cur_mt = c_void_p()
    reader = c_void_p()
    src = c_void_p()
    devs = POINTER(c_void_p)()
    dev_cnt = c_uint32(0)
    chosen_dev = c_void_p()

    try:
        hr_co = _ole32.CoInitializeEx(None, 0x0)  # COINIT_MULTITHREADED
        if hr_co in (0, 1):
            co_inited = True

        hr = _mfplat.MFStartup(_MF_VERSION, 0)
        if hr != 0:
            return None, f"MFStartup failed (0x{hr & 0xFFFFFFFF:08X})"
        mf_started = True

        hr = _mfplat.MFCreateAttributes(byref(attrs), 1)
        if hr != 0:
            return None, "MFCreateAttributes failed"
        hr = _vtbl(attrs, 24, c_long, POINTER(_GUID), POINTER(_GUID))(
            attrs, byref(_MF_DEVSOURCE_ATTR_SOURCE_TYPE), byref(_MF_DEVSOURCE_ATTR_VIDCAP)
        )
        if hr != 0:
            return None, "SetGUID(VIDCAP) failed"

        hr = _mf.MFEnumDeviceSources(attrs, byref(devs), byref(dev_cnt))
        if hr != 0 or dev_cnt.value == 0:
            return None, "未检测到可用彩色摄像头"

        chosen_idx = 0
        chosen_name = "Webcam"
        candidates: list[Tuple[int, str]] = []
        for idx in range(dev_cnt.value):
            dptr = c_void_p(devs[idx])
            name_ptr = c_wchar_p()
            name_len = c_uint32(0)
            hr_n = _vtbl(dptr, 13, c_long, POINTER(_GUID), POINTER(c_wchar_p), POINTER(c_uint32))(
                dptr, byref(_MF_DEVSOURCE_ATTR_FRIENDLY_NAME), byref(name_ptr), byref(name_len)
            )
            name = (name_ptr.value or f"Camera #{idx}") if hr_n == 0 else f"Camera #{idx}"
            if name_ptr:
                _ole32.CoTaskMemFree(name_ptr)
            candidates.append((idx, name))

        for idx, name in candidates:
            low = name.lower()
            if "ir " not in low and not low.endswith(" ir") and "infrared" not in low and "depth" not in low:
                chosen_idx = idx
                chosen_name = name
                break
        else:
            chosen_idx, chosen_name = candidates[0]

        chosen_dev = c_void_p(devs[chosen_idx])
        hr = _vtbl(chosen_dev, 33, c_long, POINTER(_GUID), POINTER(c_void_p))(
            chosen_dev, byref(_IID_IMFMediaSource), byref(src)
        )
        if hr != 0 or not src.value:
            return None, f"无法打开摄像头（{chosen_name}，错误码 0x{hr & 0xFFFFFFFF:08X}）"

        _mfplat.MFCreateAttributes(byref(sr_attrs), 1)
        _vtbl(sr_attrs, 21, c_long, POINTER(_GUID), c_uint32)(sr_attrs, byref(_MF_SR_ENABLE_VP), 1)

        hr = _mfreadwrite.MFCreateSourceReaderFromMediaSource(src, sr_attrs, byref(reader))
        if hr != 0 or not reader.value:
            return None, f"初始化摄像头读取器失败（错误码 0x{hr & 0xFFFFFFFF:08X}）"

        _mfplat.MFCreateMediaType(byref(mtype))
        _vtbl(mtype, 24, c_long, POINTER(_GUID), POINTER(_GUID))(
            mtype, byref(_MF_MT_MAJOR_TYPE), byref(_MFMediaType_Video)
        )
        _vtbl(mtype, 24, c_long, POINTER(_GUID), POINTER(_GUID))(
            mtype, byref(_MF_MT_SUBTYPE), byref(_MFVideoFormat_RGB32)
        )
        hr = _vtbl(reader, 7, c_long, c_uint32, POINTER(c_uint32), c_void_p)(
            reader, _MF_FIRST_VIDEO_STREAM, None, mtype
        )
        if hr != 0:
            return None, f"设置摄像头视频格式失败（错误码 0x{hr & 0xFFFFFFFF:08X}）"

        hr = _vtbl(reader, 6, c_long, c_uint32, POINTER(c_void_p))(
            reader, _MF_FIRST_VIDEO_STREAM, byref(cur_mt)
        )
        if hr != 0 or not cur_mt.value:
            return None, "无法获取摄像头分辨率"

        fs = c_uint64(0)
        _vtbl(cur_mt, 8, c_long, POINTER(_GUID), POINTER(c_uint64))(cur_mt, byref(_MF_MT_FRAME_SIZE), byref(fs))
        w = int(fs.value >> 32)
        h = int(fs.value & 0xFFFFFFFF)
        if w <= 0 or h <= 0:
            return None, "摄像头返回无效分辨率"

        st_u = c_uint32(0)
        hr_st = _vtbl(cur_mt, 7, c_long, POINTER(_GUID), POINTER(c_uint32))(
            cur_mt, byref(_MF_MT_DEFAULT_STRIDE), byref(st_u)
        )
        stride = c_int32(st_u.value).value if hr_st == 0 else w * 4
        abs_stride = abs(stride)
        orientation = -1 if stride < 0 else 1

        best_img: Optional[Image.Image] = None
        best_luma = -1.0
        good_frames = 0
        t_start = time.monotonic()

        for _ in range(18):
            if time.monotonic() - t_start > 2.8:
                break
            act_idx = c_uint32(0)
            flags = c_uint32(0)
            ts = c_int64(0)
            samp = c_void_p()
            hr_r = _vtbl(
                reader, 9, c_long, c_uint32, c_uint32, POINTER(c_uint32), POINTER(c_uint32), POINTER(c_int64), POINTER(c_void_p)
            )(reader, _MF_FIRST_VIDEO_STREAM, 0, byref(act_idx), byref(flags), byref(ts), byref(samp))
            if hr_r != 0 or not samp.value:
                time.sleep(0.03)
                continue

            buf = c_void_p()
            try:
                hr_b = _vtbl(samp, 41, c_long, POINTER(c_void_p))(samp, byref(buf))
                if hr_b == 0 and buf.value:
                    p_data = POINTER(c_ubyte)()
                    max_len = c_uint32(0)
                    cur_len = c_uint32(0)
                    hr_l = _vtbl(buf, 3, c_long, POINTER(POINTER(c_ubyte)), POINTER(c_uint32), POINTER(c_uint32))(
                        buf, byref(p_data), byref(max_len), byref(cur_len)
                    )
                    if hr_l == 0:
                        try:
                            need = abs_stride * h
                            if cur_len.value >= need:
                                raw = ctypes.string_at(p_data, need)
                                img = Image.frombytes("RGB", (w, h), raw, "raw", "BGRX", abs_stride, orientation)
                                good_frames += 1
                                luma = float(ImageStat.Stat(img.resize((64, 36)).convert("L")).mean[0])
                                if luma >= best_luma or good_frames <= 6:
                                    best_img = img
                                    best_luma = luma
                                if good_frames >= 6 and luma >= 18.0:
                                    break
                        finally:
                            _vtbl(buf, 4, c_long)(buf)
            finally:
                _com_release(buf)
                _com_release(samp)

        if best_img is None:
            return None, f"摄像头（{chosen_name}）未返回有效画面"

        if max_width > 0 and best_img.size[0] > max_width:
            scale = max_width / float(best_img.size[0])
            best_img = best_img.resize(
                (int(best_img.size[0] * scale), int(best_img.size[1] * scale)),
                Image.Resampling.BILINEAR,
            )

        return best_img, chosen_name
    except Exception as exc:
        return None, f"摄像头抓拍异常：{exc}"
    finally:
        _com_release(cur_mt)
        _com_release(mtype)
        _com_release(reader)
        if src.value:
            try:
                _vtbl(src, 12, c_long)(src)  # IMFMediaSource::Shutdown
            except Exception:
                pass
            _com_release(src)
        if chosen_dev.value:
            try:
                _vtbl(chosen_dev, 34, c_long)(chosen_dev)  # IMFActivate::ShutdownObject
            except Exception:
                pass
        if devs:
            for idx in range(dev_cnt.value):
                dptr = c_void_p(devs[idx])
                _com_release(dptr)
            try:
                _ole32.CoTaskMemFree(devs)
            except Exception:
                pass
        _com_release(sr_attrs)
        _com_release(attrs)
        if mf_started:
            try:
                _mfplat.MFShutdown()
            except Exception:
                pass
        if co_inited:
            try:
                _ole32.CoUninitialize()
            except Exception:
                pass


class CameraAuditManager:
    """Thread-safe, RAM-encrypted anti-tamper webcam manager with hot-reloadable settings."""

    TRIGGER_SETTING_MAP = {
        "idle_resume": "on_idle_resume",
        "unlock_wake": "on_unlock_wake",
        "usb_plug": "on_usb",
        "pin_fuse": "on_pin_fuse",
    }

    def __init__(self, db: AuditDB, pause_event: Optional[threading.Event] = None):
        self.db = db
        self._lock = threading.Lock()
        self._pause_event = pause_event
        self._last_capture_ts: float = 0.0
        self._vault_pub = load_public_key()
        self._settings_cache: Dict[str, Any] = self.db.get_camera_settings()
        self._settings_loaded_at: float = time.monotonic()

    def set_pause_event(self, pause_event: Optional[threading.Event]) -> None:
        self._pause_event = pause_event

    def reload_vault_key(self) -> bool:
        if self._pause_event is not None and self._pause_event.is_set():
            return False

        with self._lock:
            if self._pause_event is not None and self._pause_event.is_set():
                return False
            self._vault_pub = load_public_key()
            return bool(self._vault_pub is not None)

    def get_settings(self, force_reload: bool = False) -> Dict[str, Any]:
        now_m = time.monotonic()
        if force_reload or (now_m - self._settings_loaded_at >= 3.0):
            self._settings_cache = self.db.get_camera_settings()
            self._settings_loaded_at = now_m
        return self._settings_cache

    def invalidate_settings_cache(self) -> None:
        self._settings_loaded_at = 0.0

    def capture_sync(
        self,
        trigger: str,
        summary: str = "",
        urgent: bool = False,
        manual: bool = False,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """Synchronously capture 1 photo, encrypt in RAM to .jenc, and save under camera directory."""
        cfg = self.get_settings(force_reload=True)
        if not manual:
            if not cfg.get("enabled", True):
                return False, "摄像头安全抓拍未启用", None
            skey = self.TRIGGER_SETTING_MAP.get(trigger)
            if skey and not cfg.get(skey, True):
                return False, f"触发条件 {trigger} 未启用", None

        if self._pause_event is not None and self._pause_event.is_set():
            return False, "数据清理进行中，已暂停抓拍", None

        with self._lock:
            if self._pause_event is not None and self._pause_event.is_set():
                return False, "数据清理进行中，已暂停抓拍", None
            now = time.time()
            cooldown = int(cfg.get("cooldown_sec", 180))
            min_gap = 0 if manual else (10 if urgent else cooldown)
            if min_gap > 0 and (now - self._last_capture_ts) < min_gap:
                rem = int(min_gap - (now - self._last_capture_ts))
                return False, f"处于抓拍冷却期（剩余 {rem} 秒）", None

            # Pre-write quota & minimum free-disk protection (R04; manual tests still allowed if disk >= 512 MiB)
            from retention import check_disk_free_bytes
            free_bytes = check_disk_free_bytes(Path(config.DATA_DIR))
            if not manual:
                if self.db.get_meta("quota_paused", "0") == "1":
                    return False, "存储空间已达上限，已暂停自动抓拍", None
                if free_bytes < int(config.MIN_FREE_DISK_BYTES):
                    return False, "磁盘剩余空间低于 2 GiB，已暂停自动抓拍", None
            elif free_bytes < 512 * 1024 * 1024:
                return False, "磁盘剩余空间不足 512 MiB，无法保存测试照片", None

            # Strict zero-plaintext policy for biometric camera photos
            if self._vault_pub is None:
                self._vault_pub = load_public_key()
            if self._vault_pub is None:
                logger.warning("Skipped camera capture (%s): vault_pub.key not initialized (refusing plaintext face photo).", trigger)
                return False, "请先初始化加密保险箱；未初始化时禁止存储照片", None

            busy_apps = list_active_webcam_apps()
            if busy_apps:
                apps_txt = ", ".join(os.path.basename(a) for a in busy_apps[:2])
                logger.info("Skipped camera capture (%s): webcam busy by %s", trigger, apps_txt)
                return False, f"摄像头正被 {apps_txt} 占用，已自动跳过", None

            img, info = capture_webcam_pil_frame(max_width=config.CAMERA_MAX_WIDTH)
            if img is None:
                logger.warning("Camera capture failed (%s): %s", trigger, info)
                return False, info, None

            buf = io.BytesIO()
            img.save(buf, format="JPEG", quality=config.CAMERA_JPEG_QUALITY, optimize=True)
            raw_jpg = buf.getvalue()
            enc_blob = encrypt_frame_bytes(raw_jpg, self._vault_pub)

            cap_ts = time.time()
            dt = datetime.datetime.fromtimestamp(cap_ts)
            day = dt.strftime("%Y-%m-%d")
            fname = dt.strftime("%H%M%S_") + f"{dt.microsecond // 1000:03d}.jenc"
            out_dir = Path(config.CAMERA_DIR) / day
            out_dir.mkdir(parents=True, exist_ok=True)
            out_path = out_dir / fname
            atomic_write_bytes(out_path, enc_blob)

            rel_path = f"{day}/{fname}"
            w, h = img.size
            final_summary = summary or f"摄像头安全抓拍（{trigger}）"
            photo_id = self.db.insert_camera_photo(
                ts=cap_ts,
                day=day,
                rel_path=rel_path,
                size_bytes=len(enc_blob),
                width=w,
                height=h,
                trigger=trigger,
                summary=final_summary,
            )

            sev = "alert" if trigger in ("pin_fuse", "usb_plug") else ("info" if manual else "warn")
            self.db.insert_event(
                ts=cap_ts,
                day=day,
                category="security",
                event_type="CAMERA_CAPTURE",
                summary=f"摄像头已加密抓拍：{final_summary}",
                detail=f"Device={info} | {w}x{h} | {len(enc_blob) // 1024} KB | photo_id={photo_id}",
                severity=sev,
            )
            if not manual:
                self._last_capture_ts = cap_ts
            logger.info("Encrypted camera photo captured: trigger=%s path=%s size=%dB", trigger, rel_path, len(enc_blob))
            return True, f"抓拍完成（{info}，{w}×{h}，已加密保存）", {
                "id": photo_id,
                "ts": cap_ts,
                "day": day,
                "rel_path": rel_path,
                "width": w,
                "height": h,
                "size_bytes": len(enc_blob),
                "trigger": trigger,
                "summary": final_summary,
            }

    def capture_async(
        self,
        trigger: str,
        summary: str = "",
        delay_sec: float = 0.0,
        urgent: bool = False,
    ) -> None:
        """Fire-and-forget background capture so polling/IPC threads never block."""
        cfg = self.get_settings()
        if not cfg.get("enabled", True):
            return
        skey = self.TRIGGER_SETTING_MAP.get(trigger)
        if skey and not cfg.get(skey, True):
            return

        def _worker():
            if delay_sec > 0:
                if self._pause_event is not None:
                    if self._pause_event.wait(timeout=delay_sec):
                        return
                else:
                    time.sleep(delay_sec)
            if self._pause_event is not None and self._pause_event.is_set():
                return
            try:
                self.capture_sync(trigger=trigger, summary=summary, urgent=urgent, manual=False)
            except Exception as exc:
                logger.error("Async camera capture error (%s): %s", trigger, exc)

        t = threading.Thread(target=_worker, name=f"cam-{trigger}", daemon=True)
        t.start()
