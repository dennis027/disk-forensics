"""Recycle Bin $I metadata records (Vista–8: version 1; Windows 10+: version 2)."""

from __future__ import annotations

import struct

from ..timeutil import filetime, iso
from . import ArtifactRecord, ParseOutcome, TimelineHint

PARSER_VERSION = "1.0"


def parse_i_record(data: bytes, ctx=None) -> ParseOutcome:
    out = ParseOutcome("recycle_bin", PARSER_VERSION)
    if len(data) < 24:
        out.fail("record too short for a $I header")
        return out
    version, size, ft = struct.unpack_from("<QQQ", data, 0)
    if version == 1:
        path = data[24:24 + 520].decode("utf-16-le", "ignore").split("\x00", 1)[0]
    elif version == 2:
        if len(data) < 28:
            out.fail("truncated v2 $I record")
            return out
        n = struct.unpack_from("<I", data, 24)[0]
        path = data[28:28 + n * 2].decode("utf-16-le", "ignore").rstrip("\x00")
    else:
        out.fail(f"unknown $I version {version}")
        return out
    ts = filetime(ft)
    ctx = ctx or {}
    i_name = ctx.get("name", "")
    rec = {
        "original_path": path, "original_size": size, "deleted_at": iso(ts), "format_version": version,
        "i_file": i_name, "r_file": ("$R" + i_name[2:]) if i_name.upper().startswith("$I") else None,
        "user_sid": ctx.get("user"),
    }
    out.records.append(ArtifactRecord(
        "RECYCLE_BIN", f"Deleted to Recycle Bin: {path} ({size} bytes)", rec, primary_ts=ts, user=ctx.get("user"),
        timeline=[TimelineHint(ts, "Moved to Recycle Bin", "DELETION", f"{path} moved to the Recycle Bin",
                               str(ft), "FILETIME")] if ts else [],
    ))
    return out
