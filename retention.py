"""Strict dual-limit auto-rotation engine: <= 7 days AND <= 20 GB hard cap."""
from __future__ import annotations

import datetime
import logging
import os
import shutil
import time
from pathlib import Path
from typing import Dict, List, Tuple

import config
from db import AuditDB

logger = logging.getLogger("audit.retention")

GB = 1024 ** 3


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


def enforce_retention(db: AuditDB) -> Dict[str, object]:
    """Enforce both 7-day time limit and 20 GB hard size ceiling."""
    now = datetime.datetime.now()
    cutoff_dt = now - datetime.timedelta(days=config.RETENTION_DAYS)
    cutoff_day = cutoff_dt.strftime("%Y-%m-%d")
    cutoff_ts = cutoff_dt.timestamp()

    data_dir = Path(config.DATA_DIR)
    frames_dir = Path(config.FRAMES_DIR)
    camera_dir = Path(config.CAMERA_DIR)

    removed_days: List[str] = []
    removed_hours: List[str] = []

    # 1. Remove daily frame & camera folders strictly older than RETENTION_DAYS
    if frames_dir.exists():
        for day_dir in sorted(frames_dir.iterdir()):
            if day_dir.is_dir() and len(day_dir.name) == 10 and day_dir.name < cutoff_day:
                try:
                    shutil.rmtree(day_dir, ignore_errors=True)
                    removed_days.append(day_dir.name)
                except Exception as exc:
                    logger.warning("Failed removing old day folder %s: %s", day_dir, exc)

    if camera_dir.exists():
        for day_dir in sorted(camera_dir.iterdir()):
            if day_dir.is_dir() and len(day_dir.name) == 10 and day_dir.name < cutoff_day:
                try:
                    shutil.rmtree(day_dir, ignore_errors=True)
                    if f"cam:{day_dir.name}" not in removed_days:
                        removed_days.append(f"cam:{day_dir.name}")
                except Exception as exc:
                    logger.warning("Failed removing old camera day folder %s: %s", day_dir, exc)

    db_pruned = db.prune_older_than(cutoff_ts)

    # 2. Enforce 20 GB hard cap (prune oldest hourly frame folders when >= PRUNE_TRIGGER_GB)
    total_bytes = compute_dir_size_bytes(data_dir)
    trigger_bytes = int(config.PRUNE_TRIGGER_GB * GB)
    target_bytes = int(config.PRUNE_TARGET_GB * GB)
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
            try:
                shutil.rmtree(hpath, ignore_errors=True)
                db.delete_frames_for_hour(day, hour)
                total_bytes = max(0, total_bytes - b_size)
                removed_hours.append(f"{day}/{hour}")
                pruned_in_cap = True
                if hpath.parent.exists() and not any(hpath.parent.iterdir()):
                    hpath.parent.rmdir()
            except Exception as exc:
                logger.warning("Failed pruning hour bucket %s: %s", hpath, exc)

        if total_bytes > target_bytes and camera_dir.exists():
            for day_dir in sorted(camera_dir.iterdir()):
                if total_bytes <= target_bytes:
                    break
                if not day_dir.is_dir() or len(day_dir.name) != 10 or day_dir.name == cur_day:
                    continue
                c_size = compute_dir_size_bytes(day_dir)
                try:
                    shutil.rmtree(day_dir, ignore_errors=True)
                    db.delete_camera_photos_for_day(day_dir.name)
                    total_bytes = max(0, total_bytes - c_size)
                    removed_days.append(f"cam:{day_dir.name}")
                    pruned_in_cap = True
                except Exception as exc:
                    logger.warning("Failed pruning camera folder %s: %s", day_dir, exc)

    # Skip redundant re-walk when size-cap pruning did not remove any buckets
    final_bytes = compute_dir_size_bytes(data_dir) if pruned_in_cap else total_bytes
    db.set_meta("last_prune_ts", str(time.time()))
    db.set_meta("total_bytes", str(final_bytes))

    if removed_days or removed_hours:
        logger.info(
            "Retention pruned days=%s hours=%s db=%s | current_size=%.2f GB",
            removed_days,
            removed_hours,
            db_pruned,
            final_bytes / GB,
        )

    return {
        "removed_days": removed_days,
        "removed_hours": removed_hours,
        "db_pruned": db_pruned,
        "total_bytes": final_bytes,
        "total_gb": round(final_bytes / GB, 3),
        "max_gb": config.MAX_TOTAL_GB,
    }
