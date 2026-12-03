"""Scheduled tasks (Task Scheduler 2.0 XML) and Startup-folder items."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from ..timeutil import parse_iso
from . import ArtifactRecord, ParseOutcome, TimelineHint

PARSER_VERSION = "1.0"
NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
SUSPICIOUS_TOKENS = ("\\appdata\\", "\\temp\\", "\\users\\public\\", "powershell", "-enc", "mshta", "wscript",
                     "cscript", "rundll32", "regsvr32", "certutil", "bitsadmin")


def _decode_xml(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16")
    if len(data) > 1 and data[1:2] == b"\x00":
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")


def parse_task_xml(data: bytes, ctx=None) -> ParseOutcome:
    out = ParseOutcome("scheduled_task", PARSER_VERSION)
    ctx = ctx or {}
    try:
        text = _decode_xml(data)
        text = text.split("?>", 1)[1] if text.lstrip().startswith("<?xml") else text
        root = ET.fromstring(text)
    except Exception as exc:
        out.fail(f"not a Task Scheduler XML document: {exc}")
        return out
    ns = NS if root.tag.startswith(NS) else ""
    reg = root.find(f"{ns}RegistrationInfo")
    author = reg.findtext(f"{ns}Author") if reg is not None else None
    date = parse_iso(reg.findtext(f"{ns}Date")) if reg is not None else None
    actions = []
    for ex in root.iter(f"{ns}Exec"):
        actions.append({"command": ex.findtext(f"{ns}Command"), "arguments": ex.findtext(f"{ns}Arguments")})
    trig_el = root.find(f"{ns}Triggers")
    triggers = [t.tag.replace(ns, "") for t in trig_el] if trig_el is not None else []
    notable = sorted({tok for a in actions for tok in SUSPICIOUS_TOKENS
                      if tok in f"{a['command'] or ''} {a['arguments'] or ''}".lower()})
    name = ctx.get("path", "").split("/windows/system32/tasks", 1)[-1] or ctx.get("name")
    rec = {"task_name": name, "author": author, "registered": date.isoformat() if date else None,
           "actions": actions, "triggers": triggers, "notable_tokens": notable,
           "hidden": (root.findtext(f"{ns}Settings/{ns}Hidden") or "").lower() == "true"}
    cmd = "; ".join(f"{a['command']} {a['arguments'] or ''}".strip() for a in actions)
    out.records.append(ArtifactRecord(
        "SCHEDULED_TASK", f"Scheduled task {name}: {cmd}", rec, primary_ts=date,
        timeline=[TimelineHint(date, "Task Registered", "PERSISTENCE", f"Scheduled task {name} registered → {cmd}")] if date else []))
    return out


def parse_startup_item(data: bytes, ctx=None) -> ParseOutcome:
    out = ParseOutcome("startup_item", PARSER_VERSION)
    ctx = ctx or {}
    name = ctx.get("name", "")
    if name.lower() == "desktop.ini":
        out.status = "EMPTY"
        return out
    rec = {"path": ctx.get("path"), "name": name, "size": len(data)}
    if name.lower().endswith(".lnk"):
        from .lnk import parse_lnk

        sub = parse_lnk(data, ctx)
        if sub.records:
            rec["shortcut"] = sub.records[0].data
    mtime = ctx.get("modified")
    out.records.append(ArtifactRecord(
        "STARTUP_ITEM", f"Startup folder item: {name}", rec, primary_ts=mtime, user=ctx.get("user"),
        timeline=[TimelineHint(mtime, "Startup Item Modified", "PERSISTENCE", f"Startup item {name} placed")] if mtime else []))
    return out
