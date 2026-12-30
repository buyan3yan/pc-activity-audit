"""Native Win32 win32evtlog reader for System & Security logs (forward contiguous cursor, R05 fixed)."""
from __future__ import annotations

import datetime
import logging
import time
from typing import Dict, List, Tuple

import win32evtlog

import config
from db import AuditDB

logger = logging.getLogger("audit.winevents")

SYSTEM_EVENT_MAP: Dict[int, Tuple[str, str, str]] = {
    12: ("SYS_BOOT", "info", "系统启动 (Kernel-General)"),
    13: ("SYS_SHUTDOWN", "info", "系统正常关机 (Kernel-General)"),
    42: ("SYS_SLEEP", "info", "系统进入睡眠或休眠"),
    107: ("SYS_WAKE", "warn", "系统从睡眠唤醒"),
    6005: ("SYS_EVENTLOG_START", "info", "系统启动（事件日志服务已启动）"),
    6006: ("SYS_EVENTLOG_STOP", "info", "系统关机（事件日志服务已停止）"),
    6008: ("SYS_UNEXPECTED_SHUTDOWN", "alert", "系统非正常关机或意外重启"),
}

SECURITY_EVENT_MAP: Dict[int, Tuple[str, str, str]] = {
    4624: ("SEC_LOGON_OK", "info", "Windows 账户登录成功"),
    4625: ("SEC_LOGON_FAIL", "alert", "Windows 登录验证失败"),
    4800: ("SEC_LOCK", "info", "工作站已锁定 (Security)"),
    4801: ("SEC_UNLOCK", "warn", "工作站已解锁 (Security)"),
}

_LOGON_TYPE_NAMES = {
    "2": "交互式本地登录",
    "3": "网络登录",
    "4": "批处理",
    "5": "服务",
    "7": "锁屏解锁",
    "8": "网络明文",
    "10": "远程桌面 (RDP)",
    "11": "缓存交互式登录",
}


def _format_event_row(
    log_name: str,
    rid: int,
    ev_ts: float,
    eid: int,
    source: str,
    inserts,
    ev_map: Dict[int, Tuple[str, str, str]],
):
    ev_type, severity, label = ev_map[eid]
    if eid == 4624 and inserts and len(inserts) > 8:
        ltype = str(inserts[8] or "")
        if ltype not in ("2", "7", "10", "11"):
            return None
    detail_parts = [f"Channel={log_name}", f"RecordId={rid}", f"Source={source}"]
    summary = f"{label} (Event {eid})"
    if eid == 4625 and inserts:
        acct = inserts[5] if len(inserts) > 5 else ""
        ltype = str(inserts[10] if len(inserts) > 10 else "")
        ltype_desc = _LOGON_TYPE_NAMES.get(ltype, f"类型 {ltype}" if ltype else "未知类型")
        detail_parts.append(f"Account={acct}")
        detail_parts.append(f"LogonType={ltype}({ltype_desc})")
        summary = f"{label}（{ltype_desc}，Event 4625）"
    day = datetime.datetime.fromtimestamp(ev_ts).strftime("%Y-%m-%d")
    return (
        ev_ts,
        day,
        "system" if log_name == "System" else "security",
        ev_type,
        summary,
        " | ".join(detail_parts)[:300],
        severity,
    )


def _read_native_log(
    db: AuditDB,
    log_name: str,
    ev_map: Dict[int, Tuple[str, str, str]],
    meta_key: str,
    cutoff_ts: float,
    max_scan: int = 2500,
) -> Tuple[bool, int]:
    """Read Windows Event Log with contiguous forward cursor so backlogs NEVER skip unread records (R05)."""
    last_id = int(db.get_meta(meta_key, "0") or "0")
    try:
        hand = win32evtlog.OpenEventLog(None, log_name)
    except Exception as exc:
        logger.debug("Cannot open %s event log: %s", log_name, exc)
        return (False, 0)

    gap_events: List[tuple] = []
    batch_rows: List[tuple] = []
    new_cursor = last_id
    cursor_changed = False

    try:
        try:
            num_records = int(win32evtlog.GetNumberOfEventLogRecords(hand))
        except Exception:
            num_records = -1
        try:
            oldest_rec = int(win32evtlog.GetOldestEventLogRecord(hand))
        except Exception:
            oldest_rec = 0

        if num_records == 0:
            if last_id > 0:
                new_cursor = 0
                cursor_changed = True
                now_ts = time.time()
                day = datetime.datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d")
                gap_events.append((
                    now_ts,
                    day,
                    "security" if log_name == "Security" else "system",
                    "EVENTLOG_CLEARED",
                    f"检测到 {log_name} 系统日志已被清空，读取游标已重置",
                    f"Channel={log_name} | PreviousCursor={last_id}",
                    "warn",
                ))
        elif num_records > 0 and oldest_rec > 0:
            newest_est = oldest_rec + num_records - 1
            if last_id > 0 and last_id > newest_est:
                # Log was cleared and recreated with lower RecordNumbers
                logger.info("%s log cleared/wrapped (newest=%d < last_id=%d); resetting cursor.", log_name, newest_est, last_id)
                now_ts = time.time()
                day = datetime.datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d")
                gap_events.append((
                    now_ts,
                    day,
                    "security" if log_name == "Security" else "system",
                    "EVENTLOG_CLEARED",
                    f"检测到 {log_name} 日志编号回绕或曾被清除，已从当前起点继续同步",
                    f"Channel={log_name} | PreviousCursor={last_id} | NewOldest={oldest_rec}",
                    "warn",
                ))
                last_id = 0
                new_cursor = 0
                cursor_changed = True
            elif last_id > 0 and (last_id + 1) < oldest_rec:
                # Windows rotated out records between last_id and oldest_rec
                now_ts = time.time()
                day = datetime.datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d")
                gap_events.append((
                    now_ts,
                    day,
                    "security" if log_name == "Security" else "system",
                    "EVENTLOG_GAP",
                    f"{log_name} 日志因系统循环覆盖存在未同步缺口（缺失记录 {last_id + 1}–{oldest_rec - 1}）",
                    f"Channel={log_name} | LastSynced={last_id} | CurrentOldest={oldest_rec}",
                    "warn",
                ))
                last_id = oldest_rec - 1
                new_cursor = last_id
                cursor_changed = True

            start_rec = (last_id + 1) if last_id > 0 else max(oldest_rec, newest_est - max_scan + 1)
            if start_rec <= newest_est:
                flags_seek = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEEK_READ
                flags_seq = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
                scanned = 0
                first_call = True
                used_forward = False

                while scanned < max_scan:
                    try:
                        if first_call:
                            events = win32evtlog.ReadEventLog(hand, flags_seek, start_rec)
                            first_call = False
                            used_forward = True
                        else:
                            events = win32evtlog.ReadEventLog(hand, flags_seq, 0)
                    except Exception:
                        if first_call:
                            # Fallback: sequential forward read if mock/provider doesn't implement SEEK_READ
                            used_forward = False
                            break
                        break
                    if not events:
                        break
                    for ev in events:
                        scanned += 1
                        rid = int(ev.RecordNumber)
                        if rid <= last_id:
                            continue
                        new_cursor = max(new_cursor, rid)
                        cursor_changed = True
                        try:
                            ev_ts = float(ev.TimeGenerated.timestamp())
                        except Exception:
                            ev_ts = time.time()
                        if ev_ts < cutoff_ts:
                            if scanned >= max_scan:
                                break
                            continue
                        eid = int(ev.EventID) & 0xFFFF
                        if eid in ev_map:
                            row = _format_event_row(log_name, rid, ev_ts, eid, str(ev.SourceName or ""), ev.StringInserts, ev_map)
                            if row is not None:
                                batch_rows.append(row)
                        if scanned >= max_scan:
                            break

                # Fallback when ReadEventLog mock only supports backwards sequential reads (e.g., synthetic tests)
                if not used_forward:
                    new_cursor, cursor_changed = _read_backwards_with_watermark(
                        hand, log_name, ev_map, last_id, cutoff_ts, max_scan, batch_rows, db, meta_key
                    )
        else:
            # Provider did not expose num_records/oldest_rec (e.g. unit test stub) -> safe backwards reader with contiguous watermark
            new_cursor, cursor_changed = _read_backwards_with_watermark(
                hand, log_name, ev_map, last_id, cutoff_ts, max_scan, batch_rows, db, meta_key
            )
    finally:
        try:
            win32evtlog.CloseEventLog(hand)
        except Exception:
            pass

    all_rows = gap_events + batch_rows
    if all_rows or cursor_changed:
        inserted = db.insert_events_and_set_meta(all_rows, meta_key, str(new_cursor))
    else:
        inserted = 0
    return (True, inserted)


def _read_backwards_with_watermark(
    hand,
    log_name: str,
    ev_map: Dict[int, Tuple[str, str, str]],
    last_id: int,
    cutoff_ts: float,
    max_scan: int,
    out_rows: List[tuple],
    db: AuditDB,
    meta_key: str,
) -> Tuple[int, bool]:
    """Safe backwards reader for stubbed providers: persists pending backlog upper bound so NO records are skipped."""
    pending_key = f"{meta_key}_backlog_hi"
    pending_hi = int(db.get_meta(pending_key, "0") or "0")

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    scanned = 0
    reached_boundary = False
    newest_seen = 0
    oldest_seen = 0
    collected = []

    while scanned < max_scan:
        events = win32evtlog.ReadEventLog(hand, flags, 0)
        if not events:
            reached_boundary = True
            break
        stop = False
        for ev in events:
            rid = int(ev.RecordNumber)
            if newest_seen == 0:
                newest_seen = rid
                if last_id > 0 and rid < last_id:
                    last_id = 0
                    pending_hi = 0
            # Skip already-emitted upper range when draining a backlog
            if pending_hi > 0 and rid > pending_hi:
                continue
            scanned += 1
            oldest_seen = rid
            if rid <= last_id:
                reached_boundary = True
                stop = True
                break
            try:
                ev_ts = float(ev.TimeGenerated.timestamp())
            except Exception:
                ev_ts = time.time()
            if ev_ts < cutoff_ts:
                reached_boundary = True
                stop = True
                break
            eid = int(ev.EventID) & 0xFFFF
            if eid in ev_map:
                collected.append((rid, ev_ts, eid, str(ev.SourceName or ""), ev.StringInserts))
            if scanned >= max_scan:
                stop = True
                break
        if stop:
            break

    for rid, ts, eid, source, inserts in sorted(collected, key=lambda x: x[0]):
        row = _format_event_row(log_name, rid, ts, eid, source, inserts, ev_map)
        if row is not None:
            out_rows.append(row)

    if reached_boundary:
        # We continuously bridged down to last_id / cutoff -> safe to advance watermark to newest_seen!
        db.set_meta(pending_key, "0")
        final_cursor = max(last_id, newest_seen)
        return (final_cursor, final_cursor != last_id or pending_hi > 0)

    # Hit max_scan before reaching last_id: DO NOT advance last_id past unread records!
    # Record oldest_seen - 1 as backlog_hi so next sync drains older records down to last_id.
    if oldest_seen > 1:
        db.set_meta(pending_key, str(oldest_seen - 1))
    return (last_id, False)


def sync_windows_events(db: AuditDB, max_scan: int = 2500) -> int:
    """Incrementally sync System & Security logs with zero subprocess overhead."""
    ret = db.get_retention_settings()
    days = int(ret.get("retention_days", config.RETENTION_DAYS))
    cutoff_ts = time.time() - days * 86400
    sys_ok, c1 = _read_native_log(db, "System", SYSTEM_EVENT_MAP, "last_sys_record_id", cutoff_ts, max_scan=max_scan)
    sec_ok, c2 = _read_native_log(db, "Security", SECURITY_EVENT_MAP, "last_sec_record_id", cutoff_ts, max_scan=max_scan)
    db.set_meta("security_log_readable", "1" if sec_ok else "0")
    return c1 + c2
