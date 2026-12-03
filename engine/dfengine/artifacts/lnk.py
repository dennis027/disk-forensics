"""Windows Shell Link (.lnk) parser per [MS-SHLLINK].

Implemented directly (not via a wrapper) so every field we report maps to a
documented structure offset. The volume serial number and drive type in
LinkInfo are what tie a recently opened file to a specific removable volume.
"""

from __future__ import annotations

import struct

from ..timeutil import filetime, iso
from . import ArtifactRecord, ParseOutcome, TimelineHint

PARSER_VERSION = "1.0"
LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
DRIVE_TYPES = {0: "unknown", 1: "no root dir", 2: "removable", 3: "fixed", 4: "network", 5: "cd-rom", 6: "ramdisk"}

F_IDLIST, F_LINKINFO, F_NAME, F_RELPATH, F_WORKDIR, F_ARGS, F_ICON, F_UNICODE = (1 << i for i in range(8))


def _cstr(data: bytes, off: int, unicode: bool = False) -> str:
    if off <= 0 or off >= len(data):
        return ""
    if unicode:
        end = off
        while end + 1 < len(data) and data[end:end + 2] != b"\x00\x00":
            end += 2
        return data[off:end].decode("utf-16-le", "replace")
    end = data.find(b"\x00", off)
    return data[off:end if end >= 0 else len(data)].decode("cp1252", "replace")


def parse_lnk(data: bytes, ctx=None) -> ParseOutcome:
    out = ParseOutcome("lnk", PARSER_VERSION)
    if len(data) < 76 or struct.unpack_from("<I", data, 0)[0] != 0x4C or data[4:20] != LNK_CLSID:
        out.fail("not a Shell Link file (bad header size or CLSID)")
        return out
    flags, attrs = struct.unpack_from("<II", data, 20)
    created, accessed, written = struct.unpack_from("<QQQ", data, 28)
    size = struct.unpack_from("<I", data, 52)[0]
    pos = 76
    rec = {
        "target_created": iso(filetime(created)), "target_accessed": iso(filetime(accessed)),
        "target_modified": iso(filetime(written)), "target_size": size, "target_attributes": attrs,
    }
    try:
        if flags & F_IDLIST:
            pos += 2 + struct.unpack_from("<H", data, pos)[0]
        if flags & F_LINKINFO:
            li = data[pos:pos + struct.unpack_from("<I", data, pos)[0]]
            li_hdr, li_flags, vol_off, lbp_off, _cnr_off, cps_off = struct.unpack_from("<IIIIII", li, 4)
            if li_flags & 1 and vol_off:
                vsz, dtype, serial, label_off = struct.unpack_from("<IIII", li, vol_off)
                unicode_label = label_off == 0x14
                if unicode_label:
                    label_off = struct.unpack_from("<I", li, vol_off + 16)[0]
                rec["drive_type"] = DRIVE_TYPES.get(dtype, str(dtype))
                rec["volume_serial"] = f"{serial:08X}"[:4] + "-" + f"{serial:08X}"[4:]
                rec["volume_label"] = _cstr(li, vol_off + label_off, unicode_label) or None
            base = _cstr(li, lbp_off) if (li_flags & 1 and lbp_off) else ""
            if li_hdr >= 0x24:
                ub = struct.unpack_from("<I", li, 28)[0]
                if ub:
                    base = _cstr(li, ub, True) or base
            suffix = _cstr(li, cps_off) if cps_off else ""
            rec["local_path"] = (base + suffix) if base else None
            pos += len(li)
        unicode = bool(flags & F_UNICODE)
        for flag, key in ((F_NAME, "description"), (F_RELPATH, "relative_path"), (F_WORKDIR, "working_dir"),
                          (F_ARGS, "arguments"), (F_ICON, "icon_location")):
            if flags & flag:
                n = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                nbytes = n * 2 if unicode else n
                rec[key] = data[pos:pos + nbytes].decode("utf-16-le" if unicode else "cp1252", "replace")
                pos += nbytes
        # Extra data blocks: TrackerDataBlock gives the NetBIOS name of the machine that created the link.
        while pos + 8 <= len(data):
            bsize, sig = struct.unpack_from("<II", data, pos)
            if bsize < 8:
                break
            if sig == 0xA0000003 and bsize >= 0x60:
                rec["machine_id"] = data[pos + 16:pos + 32].split(b"\x00", 1)[0].decode("ascii", "replace")
            pos += bsize
    except (struct.error, IndexError) as exc:
        out.warn(f"structure truncated: {exc}")

    target = rec.get("local_path") or rec.get("relative_path") or (ctx or {}).get("name", "?")
    ts_written = filetime(written)
    mtime = (ctx or {}).get("lnk_modified")
    hints = []
    if mtime:
        hints.append(TimelineHint(mtime, "LNK Modified (last opened)", "FILE",
                                  f"{(ctx or {}).get('user') or 'user'} opened {target}"
                                  + (f" on {rec.get('drive_type')} volume {rec.get('volume_serial')}" if rec.get("volume_serial") else "")))
    out.records.append(ArtifactRecord(
        "LNK", f"Shortcut → {target}" + (f" [{rec.get('drive_type')} vol {rec.get('volume_serial')}]" if rec.get("volume_serial") else ""),
        rec, primary_ts=mtime or ts_written, user=(ctx or {}).get("user"), timeline=hints))
    return out
