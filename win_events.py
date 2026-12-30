"""Native Win32 win32evtlog reader for System & Security logs (zero PowerShell subprocess overhead)."""
from __future__ import annotations

import datetime
import logging
import time
from typing import Dict, Tuple

import win32evtlog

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
    4625: ("SEC_LOGON_FAIL", "alert", "Windows 登录或锁屏密码验证失败"),
    4800: ("SEC_LOCK", "info", "工作站已锁定 (Security)"),
    4801: ("SEC_UNLOCK", "warn", "工作站已解锁 (Security)"),
}


def _read_native_log(
    db: AuditDB,
    log_name: str,
    ev_map: Dict[int, Tuple[str, str, str]],
    meta_key: str,
    cutoff_ts: float,
    max_scan: int = 2500,
) -> Tuple[bool, int]:
    """Read newest events backwards natively via win32evtlog. Returns (readable, inserted_count)."""
    last_id = int(db.get_meta(meta_key, "0") or "0")
    try:
        hand = win32evtlog.OpenEventLog(None, log_name)
    except Exception as exc:
        logger.debug("Cannot open %s event log: %s", log_name, exc)
        return (False, 0)

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    collected = []
    scanned = 0
    max_id = last_id
    first_event = True
    cursor_reset = False

    try:
        try:
            num_records = int(win32evtlog.GetNumberOfEventLogRecords(hand))
        except Exception:
            num_records = -1
        if num_records == 0 and last_id > 0:
            last_id = 0
            max_id = 0
            cursor_reset = True

        while scanned < max_scan:
            events = win32evtlog.ReadEventLog(hand, flags, 0)
            if not events:
                break
            stop = False
            for ev in events:
                scanned += 1
                rid = int(ev.RecordNumber)
                if first_event:
                    first_event = False
                    if last_id > 0 and rid < last_id:
                        logger.info(
                            "%s event log cleared or wrapped (newest=%d < last_id=%d); resetting cursor.",
                            log_name,
                            rid,
                            last_id,
                        )
                        last_id = 0
                        max_id = 0
                        cursor_reset = True
                if rid > max_id:
                    max_id = rid
                if rid <= last_id:
                    stop = True
                    break
                try:
                    ev_ts = float(ev.TimeGenerated.timestamp())
                except Exception:
                    ev_ts = time.time()
                if ev_ts < cutoff_ts:
                    stop = True
                    break
                eid = int(ev.EventID) & 0xFFFF
                if eid in ev_map:
                    collected.append((rid, ev_ts, eid, str(ev.SourceName or ""), ev.StringInserts))
            if stop:
                break
    finally:
        try:
            win32evtlog.CloseEventLog(hand)
        except Exception:
            pass

    inserted = 0
    for rid, ts, eid, source, inserts in sorted(collected, key=lambda x: x[0]):
        ev_type, severity, label = ev_map[eid]
        # Filter out noisy non-interactive System/Service 4624 logons (2=Interactive, 7=Unlock, 10=RDP, 11=CachedInteractive)
        if eid == 4624 and inserts and len(inserts) > 8:
            ltype = str(inserts[8] or "")
            if ltype not in ("2", "7", "10", "11"):
                continue
        detail_parts = [f"RecordId={rid}", f"Source={source}"]
        if eid == 4625 and inserts:
            acct = inserts[5] if len(inserts) > 5 else ""
            ltype = inserts[10] if len(inserts) > 10 else ""
            detail_parts.append(f"Account={acct}")
            detail_parts.append(f"LogonType={ltype}")
        day = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d")
        db.insert_event(
            ts=ts,
            day=day,
            category="system" if log_name == "System" else "security",
            event_type=ev_type,
            summary=f"{label} (Event {eid})",
            detail=" | ".join(detail_parts)[:300],
            severity=severity,
        )
        inserted += 1

    if cursor_reset or max_id != last_id:
        db.set_meta(meta_key, str(max_id))
    return (True, inserted)


def sync_windows_events(db: AuditDB) -> int:
    """Incrementally sync System & Security logs with zero subprocess overhead."""
    cutoff_ts = time.time() - 7 * 86400
    sys_ok, c1 = _read_native_log(db, "System", SYSTEM_EVENT_MAP, "last_sys_record_id", cutoff_ts)
    sec_ok, c2 = _read_native_log(db, "Security", SECURITY_EVENT_MAP, "last_sec_record_id", cutoff_ts)
    db.set_meta("security_log_readable", "1" if sec_ok else "0")
    return c1 + c2
