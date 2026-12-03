"""Windows EVTX parsing (python-evtx). Every record is counted; records with
forensically significant Event IDs are kept as artifacts and timeline events."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import Counter

from ..timeutil import parse_iso
from . import ArtifactRecord, ParseOutcome, TimelineHint

PARSER_VERSION = "1.0"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# (channel substring, event id) → (category, description template)
SIGNIFICANT: dict[tuple[str, int], tuple[str, str]] = {
    ("Security", 4624): ("LOGON", "Successful logon: {TargetDomainName}\\{TargetUserName} (type {LogonType}) from {IpAddress}"),
    ("Security", 4625): ("LOGON", "Failed logon for {TargetDomainName}\\{TargetUserName} (type {LogonType}) from {IpAddress}"),
    ("Security", 4634): ("LOGON", "Logoff: {TargetDomainName}\\{TargetUserName}"),
    ("Security", 4647): ("LOGON", "User-initiated logoff: {TargetUserName}"),
    ("Security", 4648): ("LOGON", "Logon with explicit credentials: {SubjectUserName} as {TargetUserName}"),
    ("Security", 4672): ("LOGON", "Special privileges assigned to {SubjectUserName}"),
    ("Security", 4688): ("EXECUTION", "Process created: {NewProcessName} by {SubjectUserName}"),
    ("Security", 4698): ("PERSISTENCE", "Scheduled task created: {TaskName} by {SubjectUserName}"),
    ("Security", 4720): ("LOGON", "User account created: {TargetUserName} by {SubjectUserName}"),
    ("Security", 4732): ("LOGON", "Member added to group {TargetUserName}"),
    ("Security", 1102): ("SYSTEM", "Security audit log cleared by {SubjectUserName}"),
    ("Security", 6416): ("USB", "New external device recognised: {DeviceDescription} ({DeviceId})"),
    ("Security", 4663): ("FILE", "Object access: {ObjectName} by {SubjectUserName}"),
    ("System", 7045): ("PERSISTENCE", "Service installed: {ServiceName} → {ImagePath}"),
    ("System", 104): ("SYSTEM", "Event log cleared: {Channel}"),
    ("System", 6005): ("SYSTEM", "Event log service started (system boot)"),
    ("System", 6006): ("SYSTEM", "Event log service stopped (clean shutdown)"),
    ("System", 6008): ("SYSTEM", "Unexpected shutdown"),
    ("System", 20001): ("USB", "Device driver installation: {DeviceInstanceID}"),
    ("System", 20003): ("USB", "Device service added: {DeviceInstanceID}"),
    ("System", 1): ("SYSTEM", "System time changed / kernel-general event"),
    ("DriverFrameworks-UserMode", 2003): ("USB", "UMDF host load for device {InstanceId}"),
    ("DriverFrameworks-UserMode", 2100): ("USB", "Device PnP operation (connect/disconnect) {InstanceId}"),
    ("DriverFrameworks-UserMode", 2102): ("USB", "Device PnP operation completed {InstanceId}"),
    ("Partition/Diagnostic", 1006): ("USB", "Disk attached: {Manufacturer} {Model} serial {SerialNumber}"),
    ("Kernel-PnP", 400): ("USB", "Device configured: {DeviceInstanceId}"),
    ("Kernel-PnP", 410): ("USB", "Device started: {DeviceInstanceId}"),
    ("PowerShell", 4104): ("EXECUTION", "PowerShell script block executed"),
    ("TaskScheduler", 106): ("PERSISTENCE", "Scheduled task registered: {TaskName}"),
    ("TaskScheduler", 200): ("EXECUTION", "Scheduled task action started: {TaskName}"),
}

MAX_RECORDS = 2_000_000


class _Safe(dict):
    def __missing__(self, key):
        return "?"


def _parse_record_xml(xml: str) -> dict | None:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    sysn = root.find(f"{NS}System")
    if sysn is None:
        return None
    eid_el = sysn.find(f"{NS}EventID")
    tc = sysn.find(f"{NS}TimeCreated")
    prov = sysn.find(f"{NS}Provider")
    rec = {
        "event_id": int(eid_el.text) if eid_el is not None and (eid_el.text or "").isdigit() else None,
        "time_created": tc.get("SystemTime") if tc is not None else None,
        "provider": prov.get("Name") if prov is not None else None,
        "channel": (sysn.findtext(f"{NS}Channel") or ""),
        "computer": (sysn.findtext(f"{NS}Computer") or ""),
        "record_number": int(sysn.findtext(f"{NS}EventRecordID") or 0),
        "level": sysn.findtext(f"{NS}Level"),
    }
    sec = sysn.find(f"{NS}Security")
    if sec is not None and sec.get("UserID"):
        rec["user_sid"] = sec.get("UserID")
    data = {}
    for container in (root.find(f"{NS}EventData"), root.find(f"{NS}UserData")):
        if container is None:
            continue
        for i, d in enumerate(container.iter()):
            if d is container:
                continue
            name = d.get("Name") or d.tag.replace(NS, "").split("}")[-1]
            if d.text and d.text.strip():
                data[name if name not in data else f"{name}_{i}"] = d.text.strip()
    rec["data"] = data
    return rec


def _lookup(channel: str, provider: str, eid: int):
    for (chan, sid), v in SIGNIFICANT.items():
        if sid == eid and (chan.lower() in channel.lower() or chan.lower() in (provider or "").lower()):
            return v
    return None


def parse_evtx(path, ctx=None) -> ParseOutcome:
    out = ParseOutcome("evtx", PARSER_VERSION)
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:  # pragma: no cover
        out.fail(f"python-evtx unavailable: {exc}")
        return out
    counts: Counter = Counter()
    total = errors = 0
    channel_seen = ""
    try:
        with Evtx(str(path)) as log:
            hdr = log.get_file_header()
            if hdr.is_dirty():
                out.warn("log file header is marked dirty (not cleanly closed); recent records may be missing")
            for record in log.records():
                total += 1
                if total > MAX_RECORDS:
                    out.warn(f"record limit {MAX_RECORDS} reached; remaining records not parsed")
                    break
                try:
                    rec = _parse_record_xml(record.xml())
                except Exception:
                    rec = None
                if rec is None or rec["event_id"] is None:
                    errors += 1
                    continue
                channel_seen = rec["channel"] or channel_seen
                counts[(rec["channel"], rec["event_id"])] += 1
                sig = _lookup(rec["channel"], rec["provider"], rec["event_id"])
                if not sig:
                    continue
                category, template = sig
                fmt = _Safe(rec["data"])
                fmt.setdefault("Channel", rec["channel"])
                desc = template.format_map(fmt)
                ts = parse_iso(rec["time_created"])
                user = rec["data"].get("TargetUserName") or rec["data"].get("SubjectUserName")
                out.records.append(ArtifactRecord(
                    "EVENT_LOG", f"[{rec['channel']} {rec['event_id']}] {desc}", rec, primary_ts=ts, user=user,
                    timeline=[TimelineHint(ts, "Event Time", category, f"Event {rec['event_id']}: {desc}",
                                           rec["time_created"] or "", "SYSTEMTIME(ISO)")] if ts else [],
                    locator_extra={"record_number": rec["record_number"], "channel": rec["channel"]},
                ))
    except Exception as exc:
        if total == 0:
            out.fail(f"not a readable EVTX file: {exc}")
            return out
        out.warn(f"parsing stopped after {total} records: {exc}")
    if errors:
        out.warn(f"{errors} record(s) could not be decoded")
    summary = {"channel": channel_seen, "total_records": total,
               "by_event_id": {f"{c}:{e}": n for (c, e), n in counts.most_common(50)}}
    out.records.insert(0, ArtifactRecord("EVENT_LOG_SUMMARY", f"{channel_seen or 'log'}: {total} records, {len(out.records)} significant", summary))
    if total == 0:
        out.status = "EMPTY"
    return out
