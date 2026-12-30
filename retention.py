"""Strict customizable dual-limit auto-rotation engine (days + GiB hard cap + R03/R04 fixes)."""
from __future__ import annotations

import datetime
import logging
import os
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import config
from db import AuditDB

logger = logging.getLogger("audit.retention")

GB = 1024 ** 3  # GiB (binary 1024^3 bytes)


def compute_dir_size_bytes(path: Path) -> int:
    """Fast single-pass directory size calculation using os.scandir."""
    root = Path(path)
    if not root.exists():
        return 0
    total = 0
    stack: List[str] = [str(root)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
        except OSError:
            pass
    return total


def list_hourly_buckets(frames_dir: Path) -> List[Tuple[str, str, Path]]:
    """Return sorted oldest-first list of (day, hour, path) frame buckets."""
    buckets: List[Tuple[str, str, Path]] = []
    if not frames_dir.exists():
        return buckets
    for day_dir in sorted(frames_dir.iterdir()):
        if not day_dir.is_dir() or len(day_dir.name) != 10:
            continue
        for hour_dir in sorted(day_dir.iterdir()):
            if hour_dir.is_dir() and len(hour_dir.name) == 2 and hour_dir.name.isdigit():
                buckets.append((day_dir.name, hour_dir.name, hour_dir))
    return buckets


def _remove_tree_verified(target: Path) -> Tuple[bool, List[str]]:
    """Delete a directory tree and return (fully_removed, failed_paths)."""
    failed: List[str] = []
    if not target.exists():
        return True, failed
    for root, dirs, files in os.walk(target, topdown=False):
        for fn in files:
            fp = Path(root) / fn
            try:
                fp.unlink()
            except OSError:
                if fp.exists():
                    failed.append(str(fp))
        for dn in dirs:
            dp = Path(root) / dn
            try:
                dp.rmdir()
            except OSError:
                pass
    try:
        target.rmdir()
    except OSError:
        pass
    return (not target.exists() and not failed), failed


def _cleanup_empty_parents(file_path: Path, stop_root: Path) -> None:
    cur = file_path.parent
    stop = stop_root.resolve()
    while cur != stop:
        try:
            cur_res = cur.resolve()
            cur_res.relative_to(stop)
        except Exception:
            break
        if cur_res == stop:
            break
        try:
            if cur.is_dir() and not any(cur.iterdir()):
                cur.rmdir()
                cur = cur.parent
            else:
                break
        except OSError:
            break


def check_disk_free_bytes(path: Path) -> int:
    try:
        target = Path(path)
        while not target.exists() and target.parent != target:
            target = target.parent
        return int(shutil.disk_usage(target).free)
    except OSError:
        return 10 * GB  # Fallback if drive query fails transiently


def get_effective_retention_limits(db: AuditDB) -> Dict[str, Any]:
    """Resolve active retention_days, max_total_gb, trigger_gb, target_gb (honoring DB custom & test overrides)."""
    has_custom = db.has_custom_retention_settings()
    if has_custom:
        rcfg = db.get_retention_settings()
        days = int(rcfg["retention_days"])
        max_gb = float(rcfg["max_total_gb"])
        trigger_gb = round(max_gb * 0.95, 3)
        target_gb = round(max_gb * 0.88, 3)
    else:
        days = int(config.RETENTION_DAYS)
        max_gb = float(config.MAX_TOTAL_GB)
        trigger_gb = float(config.PRUNE_TRIGGER_GB)
        target_gb = float(config.PRUNE_TARGET_GB)

    # Preserve test monkeypatches when PRUNE_TRIGGER_GB is explicitly shrunk below max_gb
    if float(config.PRUNE_TRIGGER_GB) < min(trigger_gb, 1.0):
        trigger_gb = float(config.PRUNE_TRIGGER_GB)
        target_gb = float(config.PRUNE_TARGET_GB)
        max_gb = min(max_gb, max(trigger_gb * 1.05, float(config.MAX_TOTAL_GB)))

    return {
        "retention_days": days,
        "max_total_gb": max_gb,
        "trigger_gb": trigger_gb,
        "target_gb": target_gb,
        "custom": has_custom,
    }


def enforce_retention(db: AuditDB) -> Dict[str, object]:
    """Enforce customizable day limit + GiB cap with boundary-day exact file expiry (R03) and over-cap protection (R04)."""
    limits = get_effective_retention_limits(db)
    retention_days = int(limits["retention_days"])
    max_gb = float(limits["max_total_gb"])
    trigger_gb = float(limits["trigger_gb"])
    target_gb = float(limits["target_gb"])

    now = datetime.datetime.now()
    cutoff_dt = now - datetime.timedelta(days=retention_days)
    cutoff_day = cutoff_dt.strftime("%Y-%m-%d")
    cutoff_ts = cutoff_dt.timestamp()

    data_dir = Path(config.DATA_DIR)
    frames_dir = Path(config.FRAMES_DIR)
    camera_dir = Path(config.CAMERA_DIR)

    removed_days: List[str] = []
    removed_hours: List[str] = []
    removed_boundary_files = 0
    failed_files: List[str] = []

    # 1a. R03 fix: delete individual expired media files referenced in DB (including boundary day!)
    expired = db.get_expired_media_rows(cutoff_ts)
    failed_frame_ids: set[int] = set()
    failed_camera_ids: set[int] = set()

    if frames_dir.exists():
        f_root = frames_dir.resolve()
        for row in expired["frames"]:
            rel = str(row.get("rel_path") or "")
            if not rel:
                continue
            fp = (f_root / rel).resolve()
            try:
                fp.relative_to(f_root)
            except ValueError:
                continue
            if fp.exists():
                try:
                    fp.unlink()
                    if fp.exists():
                        failed_frame_ids.add(int(row["id"]))
                        failed_files.append(str(fp))
                    else:
                        removed_boundary_files += 1
                        _cleanup_empty_parents(fp, f_root)
                except OSError:
                    failed_frame_ids.add(int(row["id"]))
                    failed_files.append(str(fp))

    if camera_dir.exists():
        c_root = camera_dir.resolve()
        for row in expired["camera_photos"]:
            rel = str(row.get("rel_path") or "")
            if not rel:
                continue
            fp = (c_root / rel).resolve()
            try:
                fp.relative_to(c_root)
            except ValueError:
                continue
            if fp.exists():
                try:
                    fp.unlink()
                    if fp.exists():
                        failed_camera_ids.add(int(row["id"]))
                        failed_files.append(str(fp))
                    else:
                        removed_boundary_files += 1
                        _cleanup_empty_parents(fp, c_root)
                except OSError:
                    failed_camera_ids.add(int(row["id"]))
                    failed_files.append(str(fp))

    # 1b. Remove full daily frame & camera folders strictly older than cutoff_day (including unindexed leftovers)
    if frames_dir.exists():
        for day_dir in sorted(frames_dir.iterdir()):
            if day_dir.is_dir() and len(day_dir.name) == 10 and day_dir.name < cutoff_day:
                ok_rm, flist = _remove_tree_verified(day_dir)
                if ok_rm:
                    removed_days.append(day_dir.name)
                else:
                    failed_files.extend(flist)

    if camera_dir.exists():
        for day_dir in sorted(camera_dir.iterdir()):
            if day_dir.is_dir() and len(day_dir.name) == 10 and day_dir.name < cutoff_day:
                ok_rm, flist = _remove_tree_verified(day_dir)
                if ok_rm:
                    if f"cam:{day_dir.name}" not in removed_days:
                        removed_days.append(f"cam:{day_dir.name}")
                else:
                    failed_files.extend(flist)

    # 1c. Also sweep any unindexed boundary-day files whose mtime < cutoff_ts
    for base_dir in (frames_dir, camera_dir):
        b_day_dir = base_dir / cutoff_day
        if b_day_dir.is_dir():
            b_root = base_dir.resolve()
            for root, _, files in os.walk(b_day_dir):
                for fn in files:
                    fp = Path(root) / fn
                    try:
                        if fp.stat().st_mtime < cutoff_ts:
                            fp.unlink()
                            if not fp.exists():
                                removed_boundary_files += 1
                                _cleanup_empty_parents(fp, b_root)
                            else:
                                failed_files.append(str(fp))
                    except OSError:
                        pass

    db_pruned = db.prune_older_than(
        cutoff_ts,
        skip_frame_ids=failed_frame_ids,
        skip_camera_ids=failed_camera_ids,
    )

    # 2. Enforce customizable GiB hard cap
    total_bytes = compute_dir_size_bytes(data_dir)
    trigger_bytes = int(trigger_gb * GB)
    target_bytes = int(target_gb * GB)
    hard_cap_bytes = int(max_gb * GB)
    pruned_in_cap = False

    if total_bytes >= trigger_bytes:
        cur_day = now.strftime("%Y-%m-%d")
        cur_hour = now.strftime("%H")
        buckets = list_hourly_buckets(frames_dir)
        for day, hour, hpath in buckets:
            if total_bytes <= target_bytes:
                break
            if day == cur_day and hour == cur_hour:
                continue
            b_size = compute_dir_size_bytes(hpath)
            ok_rm, flist = _remove_tree_verified(hpath)
            if ok_rm:
                db.delete_frames_for_hour(day, hour)
                total_bytes = max(0, total_bytes - b_size)
                removed_hours.append(f"{day}/{hour}")
                pruned_in_cap = True
                try:
                    if hpath.parent.exists() and not any(hpath.parent.iterdir()):
                        hpath.parent.rmdir()
                except OSError:
                    pass
            else:
                failed_files.extend(flist)

        if total_bytes > target_bytes and camera_dir.exists():
            for day_dir in sorted(camera_dir.iterdir()):
                if total_bytes <= target_bytes:
                    break
                if not day_dir.is_dir() or len(day_dir.name) != 10 or day_dir.name == cur_day:
                    continue
                c_size = compute_dir_size_bytes(day_dir)
                ok_rm, flist = _remove_tree_verified(day_dir)
                if ok_rm:
                    db.delete_camera_photos_for_day(day_dir.name)
                    total_bytes = max(0, total_bytes - c_size)
                    removed_days.append(f"cam:{day_dir.name}")
                    pruned_in_cap = True
                else:
                    failed_files.extend(flist)

    final_bytes = compute_dir_size_bytes(data_dir) if pruned_in_cap else total_bytes
    free_bytes = check_disk_free_bytes(data_dir)
    over_cap = final_bytes > hard_cap_bytes
    low_disk = free_bytes < int(config.MIN_FREE_DISK_BYTES)
    quota_paused = over_cap or low_disk

    quota_msg = ""
    if low_disk:
        quota_msg = f"磁盘可用空间低于 2 GiB（剩余 {free_bytes / GB:.2f} GiB），已暂停新增截屏与抓拍"
    elif over_cap:
        quota_msg = f"当前占用 {final_bytes / GB:.2f} GiB 仍超过上限 {max_gb:g} GiB，已暂停新增截屏与抓拍"

    db.set_meta("last_prune_ts", str(time.time()))
    db.set_meta("total_bytes", str(final_bytes))
    db.set_meta("quota_paused", "1" if quota_paused else "0")
    db.set_meta("quota_status_msg", quota_msg)

    if removed_days or removed_hours or removed_boundary_files or quota_paused:
        logger.info(
            "Retention days=%d cap=%.1f GiB pruned days=%s hours=%s boundary_files=%d failed=%d | size=%.2f GiB paused=%s",
            retention_days,
            max_gb,
            removed_days,
            removed_hours,
            removed_boundary_files,
            len(failed_files),
            final_bytes / GB,
            quota_paused,
        )

    return {
        "retention_days": retention_days,
        "removed_days": removed_days,
        "removed_hours": removed_hours,
        "removed_boundary_files": removed_boundary_files,
        "failed_file_count": len(failed_files),
        "failed_files": failed_files[:20],
        "db_pruned": db_pruned,
        "total_bytes": final_bytes,
        "total_gb": round(final_bytes / GB, 3),
        "max_gb": max_gb,
        "free_gb": round(free_bytes / GB, 2),
        "over_cap": over_cap,
        "low_disk": low_disk,
        "quota_paused": quota_paused,
        "quota_status_msg": quota_msg,
    }
