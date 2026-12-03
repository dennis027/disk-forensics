"""Operating-system and application artifact extraction.

Each parser receives the bytes of one file extracted (read-only) from the
evidence, or a scratch copy of it, and returns ArtifactRecords. Parsers never
raise for malformed input: they return a ParseOutcome with status PARTIAL or
FAILED and human-readable messages, so the platform can show exactly what
was and was not understood.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class TimelineHint:
    ts: datetime
    ts_kind: str          # e.g. "Last Run", "Key Last Write", "Visit"
    category: str         # FILE, USB, EXECUTION, WEB, DOWNLOAD, LOGON, SYSTEM, DELETION, PERSISTENCE
    description: str
    ts_original: str = ""  # raw value as stored (FILETIME int, WebKit µs, ...)
    ts_source_format: str = ""  # FILETIME, WEBKIT, PRTIME, UNIX, SYSTEMTIME, ...


@dataclass
class ArtifactRecord:
    artifact_type: str
    summary: str
    data: dict
    primary_ts: datetime | None = None
    user: str | None = None
    timeline: list[TimelineHint] = field(default_factory=list)
    locator_extra: dict = field(default_factory=dict)  # e.g. registry key path, record number


@dataclass
class ParseOutcome:
    parser: str
    parser_version: str
    status: str = "OK"  # OK / PARTIAL / FAILED / EMPTY
    messages: list[str] = field(default_factory=list)
    records: list[ArtifactRecord] = field(default_factory=list)

    def warn(self, msg: str):
        self.messages.append(msg)
        if self.status == "OK":
            self.status = "PARTIAL"

    def fail(self, msg: str):
        self.messages.append(msg)
        self.status = "FAILED"


# (rule name, glob on the case-insensitive path within the volume, parser key)
DISCOVERY_RULES: list[tuple[str, str, str]] = [
    ("Registry: SYSTEM", "/windows/system32/config/system", "registry_system"),
    ("Registry: SOFTWARE", "/windows/system32/config/software", "registry_software"),
    ("Registry: SAM", "/windows/system32/config/sam", "registry_sam"),
    ("Registry: NTUSER.DAT", "/users/*/ntuser.dat", "registry_ntuser"),
    ("Windows Event Log", "/windows/system32/winevt/logs/*.evtx", "evtx"),
    ("Prefetch", "/windows/prefetch/*.pf", "prefetch"),
    ("Recycle Bin $I record", "/$recycle.bin/*/$i*", "recycle_bin"),
    ("Recent LNK", "/users/*/appdata/roaming/microsoft/windows/recent/*.lnk", "lnk"),
    ("Desktop LNK", "/users/*/desktop/*.lnk", "lnk"),
    ("Chrome history", "/users/*/appdata/local/google/chrome/user data/*/history", "chromium_history"),
    ("Edge history", "/users/*/appdata/local/microsoft/edge/user data/*/history", "chromium_history"),
    ("Firefox history", "/users/*/appdata/roaming/mozilla/firefox/profiles/*/places.sqlite", "firefox_history"),
    ("Scheduled task", "/windows/system32/tasks/*", "scheduled_task"),
    ("Startup folder item", "/users/*/appdata/roaming/microsoft/windows/start menu/programs/startup/*", "startup_item"),
    ("Startup folder item (all users)", "/programdata/microsoft/windows/start menu/programs/startup/*", "startup_item"),
]

METADATA_EXTS = {
    "jpg": "exif", "jpeg": "exif", "tif": "exif", "tiff": "exif", "heic": "exif",
    "pdf": "pdf_meta",
    "docx": "ooxml_meta", "xlsx": "ooxml_meta", "pptx": "ooxml_meta",
    "doc": "ole_meta", "xls": "ole_meta", "ppt": "ole_meta",
    "eml": "email", "mbox": "email",
    "zip": "zip_listing",
}

_USER_RE = re.compile(r"^/users/([^/]+)/", re.I)
_SID_RE = re.compile(r"^/\$recycle\.bin/(s-1-[0-9-]+)/", re.I)


def match_rule(path: str) -> tuple[str, str] | None:
    p = path.lower()
    for name, pattern, parser in DISCOVERY_RULES:
        if fnmatch.fnmatchcase(p, pattern):
            if parser == "scheduled_task" and p.count("/") < 4:
                continue
            return name, parser
    ext = p.rsplit(".", 1)[-1] if "." in p.rsplit("/", 1)[-1] else ""
    if ext in METADATA_EXTS:
        return f"Metadata ({ext})", METADATA_EXTS[ext]
    return None


def user_from_path(path: str) -> str | None:
    m = _USER_RE.match(path)
    if m:
        return m.group(1)
    m = _SID_RE.match(path)
    return m.group(1).upper() if m else None


def get_parser(key: str):
    from . import browsers, evtx, lnk, metadata, prefetch, recycle, registry, tasks

    return {
        "registry_system": registry.parse_system,
        "registry_software": registry.parse_software,
        "registry_sam": registry.parse_sam,
        "registry_ntuser": registry.parse_ntuser,
        "evtx": evtx.parse_evtx,
        "prefetch": prefetch.parse_prefetch,
        "recycle_bin": recycle.parse_i_record,
        "lnk": lnk.parse_lnk,
        "chromium_history": browsers.parse_chromium,
        "firefox_history": browsers.parse_firefox,
        "scheduled_task": tasks.parse_task_xml,
        "startup_item": tasks.parse_startup_item,
        "exif": metadata.parse_exif,
        "pdf_meta": metadata.parse_pdf,
        "ooxml_meta": metadata.parse_ooxml,
        "ole_meta": metadata.parse_ole,
        "email": metadata.parse_email,
        "zip_listing": metadata.parse_zip,
    }[key]


# Parsers that need a file on disk (scratch copy) rather than bytes.
PATH_PARSERS = {"registry_system", "registry_software", "registry_sam", "registry_ntuser", "evtx",
                "chromium_history", "firefox_history"}
