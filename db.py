"""SQLite storage layer (WAL mode, thread-safe) for PC Activity Audit."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

import config

_mirror_log = None
_mirror_log_path: Optional[Path] = None
_WAL_TRUNCATE_THRESHOLD_BYTES = 2 * 1024 * 1024  # 2 MB
_REQUIRED_TABLES = {"window_spans", "events", "frames", "camera_photos", "meta"}


def _get_mirror_log():
    global _mirror_log, _mirror_log_path
    cur_path = Path(config.MIRROR_LOG_PATH)
    if _mirror_log is None or _mirror_log_path != cur_path:
        try:
            from device_audit import MirrorEvidenceLog
            _mirror_log = MirrorEvidenceLog(cur_path)
            _mirror_log_path = cur_path
        except Exception:
            _mirror_log = False
            _mirror_log_path = cur_path
    return _mirror_log if _mirror_log else None


SCHEMA_SQL = """
PRAGMA auto_vacuum = INCREMENTAL;

CREATE TABLE IF NOT EXISTS window_spans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    start_ts REAL NOT NULL,
    end_ts REAL NOT NULL,
    day TEXT NOT NULL,
    exe_name TEXT NOT NULL,
    exe_path TEXT NOT NULL,
    window_title TEXT NOT NULL,
    is_idle INTEGER NOT NULL DEFAULT 0,
    is_locked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ws_day_start ON window_spans(day, start_ts);
CREATE INDEX IF NOT EXISTS idx_ws_start ON window_spans(start_ts);
CREATE INDEX IF NOT EXISTS idx_ws_exe ON window_spans(exe_name);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    day TEXT NOT NULL,
    category TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    summary TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ev_day_ts ON events(day, ts);
CREATE INDEX IF NOT EXISTS idx_ev_day_cat_ts ON events(day, category, ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_ev_cat ON events(category, ts);

CREATE TABLE IF NOT EXISTS frames (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    day TEXT NOT NULL,
    hour TEXT NOT NULL,
    rel_path TEXT NOT NULL UNIQUE,
    size_bytes INTEGER NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    exe_name TEXT NOT NULL DEFAULT '',
    window_title TEXT NOT NULL DEFAULT '',
    trigger TEXT NOT NULL DEFAULT 'change'
);
CREATE INDEX IF NOT EXISTS idx_fr_day_ts ON frames(day, ts);
CREATE INDEX IF NOT EXISTS idx_fr_day_hour ON frames(day, hour);
CREATE INDEX IF NOT EXISTS idx_fr_ts ON frames(ts);

CREATE TABLE IF NOT EXISTS camera_photos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    day TEXT NOT NULL,
    rel_path TEXT NOT NULL UNIQUE,
    size_bytes INTEGER NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    trigger TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_cam_day_ts ON camera_photos(day, ts);
CREATE INDEX IF NOT EXISTS idx_cam_ts ON camera_photos(ts);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def _sanitize_camera_settings(parsed: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    merged = dict(config.DEFAULT_CAMERA_SETTINGS)
    if isinstance(parsed, dict):
        for k in merged:
            if k in parsed:
                merged[k] = parsed[k]
    merged["enabled"] = bool(merged.get("enabled", True))
    try:
        idle_m = float(merged.get("idle_threshold_min", 10))
    except Exception:
        idle_m = 10.0
    idle_m = round(max(0.5, min(240.0, idle_m)), 1)
    merged["idle_threshold_min"] = int(idle_m) if idle_m.is_integer() else idle_m
    try:
        cd = int(float(merged.get("cooldown_sec", 180)))
    except Exception:
        cd = 180
    merged["cooldown_sec"] = max(10, min(3600, cd))
    try:
        lm = int(float(merged.get("lock_min_sec", 180)))
    except Exception:
        lm = 180
    merged["lock_min_sec"] = max(0, min(3600, lm))
    for bkey in ("on_idle_resume", "on_unlock_wake", "on_usb", "on_pin_fuse"):
        merged[bkey] = bool(merged.get(bkey, True))
    return merged


def _sanitize_retention_settings(parsed: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    merged = dict(config.DEFAULT_RETENTION_SETTINGS)
    if isinstance(parsed, dict):
        for k in merged:
            if k in parsed:
                merged[k] = parsed[k]
    try:
        days = int(round(float(merged.get("retention_days", config.RETENTION_DAYS))))
    except Exception:
        days = int(config.RETENTION_DAYS)
    merged["retention_days"] = max(1, min(365, days))
    try:
        max_gb = float(merged.get("max_total_gb", config.MAX_TOTAL_GB))
    except Exception:
        max_gb = float(config.MAX_TOTAL_GB)
    max_gb = round(max(1.0, min(500.0, max_gb)), 1)
    merged["max_total_gb"] = int(max_gb) if max_gb.is_integer() else max_gb
    return merged


def _sanitize_privacy_settings(parsed: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    merged = dict(config.DEFAULT_PRIVACY_SETTINGS)
    if isinstance(parsed, dict) and "skip_private_browser" in parsed:
        merged["skip_private_browser"] = bool(parsed["skip_private_browser"])
    merged["skip_private_browser"] = bool(merged.get("skip_private_browser", True))
    return merged


class AuditDB:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path) if db_path is not None else Path(config.DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout = 15000;")
            self.create_all()
            self._conn.execute("PRAGMA journal_mode = WAL;")
            self._conn.execute("PRAGMA synchronous = NORMAL;")
            self._conn.execute("PRAGMA temp_store = MEMORY;")

    def create_all(self) -> None:
        """Idempotently ensure schema tables exist; skip DDL when user_version >= 2 and intact."""
        with self._lock:
            uv = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
            existing = {
                r[0]
                for r in self._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            missing_tables = not _REQUIRED_TABLES.issubset(existing)
            is_brand_new = len(existing & _REQUIRED_TABLES) == 0
            if uv < 2 or missing_tables:
                self._conn.executescript(SCHEMA_SQL)
                if is_brand_new and uv < 2:
                    self._conn.execute("PRAGMA user_version = 2;")
                self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
                self._conn.close()
            except Exception:
                pass

    def insert_window_span(
        self,
        start_ts: float,
        end_ts: float,
        day: str,
        exe_name: str,
        exe_path: str,
        window_title: str,
        is_idle: bool,
        is_locked: bool,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO window_spans
                    (start_ts, end_ts, day, exe_name, exe_path, window_title, is_idle, is_locked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (start_ts, end_ts, day, exe_name, exe_path, window_title, int(is_idle), int(is_locked)),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def extend_window_span(self, span_id: int, end_ts: float) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE window_spans SET end_ts = ? WHERE id = ?",
                (end_ts, span_id),
            )
            self._conn.commit()

    def insert_event(
        self,
        ts: float,
        day: str,
        category: str,
        event_type: str,
        summary: str,
        detail: str = "",
        severity: str = "info",
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO events (ts, day, category, event_type, severity, summary, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, day, category, event_type, severity, summary, detail),
            )
            self._conn.commit()
            row_id = int(cur.lastrowid)
        if severity in ("warn", "alert"):
            ml = _get_mirror_log()
            if ml is not None:
                ml.append(ts, event_type, severity, summary, detail)
        return row_id

    def insert_frame(
        self,
        ts: float,
        day: str,
        hour: str,
        rel_path: str,
        size_bytes: int,
        width: int,
        height: int,
        exe_name: str,
        window_title: str,
        trigger: str,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO frames
                    (ts, day, hour, rel_path, size_bytes, width, height, exe_name, window_title, trigger)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, day, hour, rel_path, size_bytes, width, height, exe_name, window_title, trigger),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def insert_camera_photo(
        self,
        ts: float,
        day: str,
        rel_path: str,
        size_bytes: int,
        width: int,
        height: int,
        trigger: str,
        summary: str = "",
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO camera_photos
                    (ts, day, rel_path, size_bytes, width, height, trigger, summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, day, rel_path, size_bytes, width, height, trigger, summary),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_camera_photo_rel_path(self, photo_id: int) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT rel_path FROM camera_photos WHERE id = ?",
                (photo_id,),
            ).fetchone()
            return str(row["rel_path"]) if row else None

    def delete_camera_photo(self, photo_id: int) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT rel_path FROM camera_photos WHERE id = ?",
                (photo_id,),
            ).fetchone()
            if not row:
                return None
            rel = row["rel_path"]
            self._conn.execute("DELETE FROM camera_photos WHERE id = ?", (photo_id,))
            self._conn.commit()
            return rel

    def delete_camera_photo_safe(self, photo_id: int, camera_dir: Optional[Path] = None) -> tuple[bool, str]:
        """Verify encrypted file removal on disk BEFORE removing DB row (prevents R14 orphans)."""
        cam_root = (Path(camera_dir) if camera_dir is not None else Path(config.CAMERA_DIR)).resolve()
        rel = self.get_camera_photo_rel_path(photo_id)
        if not rel:
            return (False, "照片记录不存在")
        target = (cam_root / rel).resolve()
        try:
            target.relative_to(cam_root)
        except ValueError:
            return (False, "文件路径越界，已拒绝删除")

        if target.exists():
            try:
                target.unlink()
            except OSError as exc:
                return (False, f"磁盘文件删除失败（可能正被占用）：{exc}")
            if target.exists():
                return (False, "磁盘文件仍然存在，已保留记录供重试")

        # File confirmed absent -> remove DB index and empty parent folder
        self.delete_camera_photo(photo_id)
        try:
            if target.parent.is_dir() and target.parent != cam_root and not any(target.parent.iterdir()):
                target.parent.rmdir()
        except OSError:
            pass
        return (True, "ok")

    def insert_events_and_set_meta(
        self,
        events_batch: List[tuple],
        meta_key: str,
        meta_value: str,
    ) -> int:
        """Atomically insert event rows and update a cursor meta key in one SQLite transaction (R05)."""
        inserted = 0
        mirror_items: List[tuple] = []
        with self._lock:
            for item in events_batch:
                ts, day, category, event_type, summary, detail, severity = item
                self._conn.execute(
                    """
                    INSERT INTO events (ts, day, category, event_type, severity, summary, detail)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ts, day, category, event_type, severity, summary, detail),
                )
                inserted += 1
                if severity in ("warn", "alert"):
                    mirror_items.append((ts, event_type, severity, summary, detail))
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (meta_key, meta_value),
            )
            self._conn.commit()
        if mirror_items:
            ml = _get_mirror_log()
            if ml is not None:
                for ts, event_type, severity, summary, detail in mirror_items:
                    ml.append(ts, event_type, severity, summary, detail)
        return inserted

    def get_retention_settings(self) -> Dict[str, Any]:
        with self._lock:
            raw = self.get_meta("retention_settings", "")
        parsed = None
        if raw:
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    parsed = obj
            except Exception:
                parsed = None
        return _sanitize_retention_settings(parsed)

    def has_custom_retention_settings(self) -> bool:
        with self._lock:
            return bool(self.get_meta("retention_settings", "").strip())

    def set_retention_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = ?",
                ("retention_settings",),
            ).fetchone()
            parsed: Dict[str, Any] = {}
            if row and row["value"]:
                try:
                    obj = json.loads(row["value"])
                    if isinstance(obj, dict):
                        parsed = obj
                except Exception:
                    parsed = {}
            cur = _sanitize_retention_settings(parsed)
            if isinstance(updates, dict):
                for k in cur:
                    if k in updates:
                        cur[k] = updates[k]
            sanitized = _sanitize_retention_settings(cur)
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                ("retention_settings", json.dumps(sanitized, ensure_ascii=False)),
            )
            self._conn.commit()
            return sanitized

    def get_privacy_settings(self) -> Dict[str, Any]:
        with self._lock:
            raw = self.get_meta("privacy_settings", "")
        parsed = None
        if raw:
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    parsed = obj
            except Exception:
                parsed = None
        return _sanitize_privacy_settings(parsed)

    def set_privacy_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = ?",
                ("privacy_settings",),
            ).fetchone()
            parsed: Dict[str, Any] = {}
            if row and row["value"]:
                try:
                    obj = json.loads(row["value"])
                    if isinstance(obj, dict):
                        parsed = obj
                except Exception:
                    parsed = {}
            cur = _sanitize_privacy_settings(parsed)
            if isinstance(updates, dict):
                for k in cur:
                    if k in updates:
                        cur[k] = updates[k]
            sanitized = _sanitize_privacy_settings(cur)
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                ("privacy_settings", json.dumps(sanitized, ensure_ascii=False)),
            )
            self._conn.commit()
            return sanitized

    def get_expired_media_rows(self, cutoff_ts: float) -> Dict[str, List[Dict[str, Any]]]:
        with self._lock:
            fr = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT id, rel_path FROM frames WHERE ts < ?",
                    (cutoff_ts,),
                ).fetchall()
            ]
            cm = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT id, rel_path FROM camera_photos WHERE ts < ?",
                    (cutoff_ts,),
                ).fetchall()
            ]
        return {"frames": fr, "camera_photos": cm}

    def delete_frames_by_ids(self, ids: List[int]) -> int:
        if not ids:
            return 0
        with self._lock:
            placeholders = ",".join("?" for _ in ids)
            c = self._conn.execute(f"DELETE FROM frames WHERE id IN ({placeholders})", tuple(ids)).rowcount
            self._conn.commit()
            return int(c)

    def delete_camera_photos_by_ids(self, ids: List[int]) -> int:
        if not ids:
            return 0
        with self._lock:
            placeholders = ",".join("?" for _ in ids)
            c = self._conn.execute(f"DELETE FROM camera_photos WHERE id IN ({placeholders})", tuple(ids)).rowcount
            self._conn.commit()
            return int(c)

    def get_camera_settings(self) -> Dict[str, Any]:
        with self._lock:
            raw = self.get_meta("camera_settings", "")
        parsed = None
        if raw:
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    parsed = obj
            except Exception:
                parsed = None
        return _sanitize_camera_settings(parsed)

    def set_camera_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = ?",
                ("camera_settings",),
            ).fetchone()
            parsed: Dict[str, Any] = {}
            if row and row["value"]:
                try:
                    obj = json.loads(row["value"])
                    if isinstance(obj, dict):
                        parsed = obj
                except Exception:
                    parsed = {}
            cur = _sanitize_camera_settings(parsed)
            if isinstance(updates, dict):
                for k in cur:
                    if k in updates:
                        cur[k] = updates[k]
            sanitized = _sanitize_camera_settings(cur)
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                ("camera_settings", json.dumps(sanitized, ensure_ascii=False)),
            )
            self._conn.commit()
            return sanitized

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            self._conn.commit()

    def get_meta(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def prune_older_than(
        self,
        cutoff_ts: float,
        skip_frame_ids: Optional[set[int]] = None,
        skip_camera_ids: Optional[set[int]] = None,
    ) -> Dict[str, int]:
        skip_f = skip_frame_ids or set()
        skip_c = skip_camera_ids or set()
        with self._lock:
            if skip_f:
                ph = ",".join("?" for _ in skip_f)
                c1 = self._conn.execute(
                    f"DELETE FROM frames WHERE ts < ? AND id NOT IN ({ph})",
                    (cutoff_ts, *skip_f),
                ).rowcount
            else:
                c1 = self._conn.execute("DELETE FROM frames WHERE ts < ?", (cutoff_ts,)).rowcount
            c2 = self._conn.execute("DELETE FROM window_spans WHERE end_ts < ?", (cutoff_ts,)).rowcount
            c3 = self._conn.execute("DELETE FROM events WHERE ts < ?", (cutoff_ts,)).rowcount
            if skip_c:
                ph = ",".join("?" for _ in skip_c)
                c4 = self._conn.execute(
                    f"DELETE FROM camera_photos WHERE ts < ? AND id NOT IN ({ph})",
                    (cutoff_ts, *skip_c),
                ).rowcount
            else:
                c4 = self._conn.execute("DELETE FROM camera_photos WHERE ts < ?", (cutoff_ts,)).rowcount
            self._conn.commit()
            try:
                av = int(self._conn.execute("PRAGMA auto_vacuum").fetchone()[0])
                if av > 0:
                    self._conn.execute("PRAGMA incremental_vacuum(200)")
                wal_path = Path(str(self.db_path) + "-wal")
                if wal_path.is_file() and wal_path.stat().st_size > _WAL_TRUNCATE_THRESHOLD_BYTES:
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                elif (c1 + c2 + c3 + c4) > 0:
                    self._conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            except Exception:
                pass
        ml = _get_mirror_log()
        if ml is not None:
            ml.prune_older_than(cutoff_ts)
        return {"frames": c1, "window_spans": c2, "events": c3, "camera_photos": c4}

    def purge_all_tables(self) -> Dict[str, Any]:
        """Erase all frames, camera_photos, window_spans, events, compact DB, and report honest receipts."""
        vacuum_ok = False
        with self._lock:
            c1 = self._conn.execute("DELETE FROM frames").rowcount
            c2 = self._conn.execute("DELETE FROM window_spans").rowcount
            c3 = self._conn.execute("DELETE FROM events").rowcount
            c4 = self._conn.execute("DELETE FROM camera_photos").rowcount
            self._conn.commit()
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self._conn.execute("VACUUM")
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                vacuum_ok = True
            except Exception:
                vacuum_ok = False
        mirror_cleared = True
        ml = _get_mirror_log()
        if ml is not None:
            mirror_cleared = bool(ml.clear())
        return {
            "frames": c1,
            "window_spans": c2,
            "events": c3,
            "camera_photos": c4,
            "vacuum_ok": vacuum_ok,
            "mirror_cleared": mirror_cleared,
        }

    def delete_camera_photos_for_day(self, day: str) -> int:
        with self._lock:
            c = self._conn.execute(
                "DELETE FROM camera_photos WHERE day = ?",
                (day,),
            ).rowcount
            self._conn.commit()
            return c

    def delete_frames_for_hour(self, day: str, hour: str) -> int:
        with self._lock:
            c = self._conn.execute(
                "DELETE FROM frames WHERE day = ? AND hour = ?",
                (day, hour),
            ).rowcount
            self._conn.commit()
            return c

    def query_all(self, sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def query_one(self, sql: str, params: tuple = ()) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
            return dict(row) if row else None


def open_readonly_db(db_path: Optional[Path] = None) -> sqlite3.Connection:
    p = Path(db_path) if db_path is not None else Path(config.DB_PATH)
    uri = p.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    conn.execute("PRAGMA busy_timeout = 15000;")
    return conn
