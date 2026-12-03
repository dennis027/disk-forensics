"""Writers for LNK, Prefetch (with real MAM/LZXPRESS-Huffman compression),
Recycle Bin $I records, Task Scheduler XML and Chromium History databases."""

from __future__ import annotations

import sqlite3
import struct
from datetime import datetime, timezone
from pathlib import Path


def ft(dt: datetime) -> int:
    return int((dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)


def webkit(dt: datetime) -> int:
    return int((dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 1_000_000)


# --------------------------------------------------------------------- LNK
def lnk(target: str, created: datetime, modified: datetime, accessed: datetime, size: int,
        drive_type: int = 3, volume_serial: int = 0, volume_label: str = "", machine_id: str = "",
        working_dir: str | None = None, attributes: int = 0x20) -> bytes:
    flags = 0x02 | 0x80  # HasLinkInfo | IsUnicode
    if working_dir:
        flags |= 0x10
    hdr = struct.pack("<I16sIIQQQIIIHHII", 0x4C, bytes.fromhex("0114020000000000c000000000000046"), flags,
                      attributes, ft(created), ft(accessed), ft(modified), size, 0, 1, 0, 0, 0, 0)
    hdr = hdr.ljust(76, b"\x00")
    label = volume_label.encode("cp1252") + b"\x00"
    volid = struct.pack("<IIII", 16 + len(label), drive_type, volume_serial, 0x10) + label
    base = target.encode("cp1252", "replace") + b"\x00"
    header_size = 0x1C
    vol_off = header_size
    lbp_off = vol_off + len(volid)
    cps_off = lbp_off + len(base)
    body = volid + base + b"\x00"
    linkinfo = struct.pack("<IIIIIII", header_size + len(body), header_size, 1, vol_off, lbp_off, 0, cps_off) + body
    strings = b""
    if working_dir:
        strings += struct.pack("<H", len(working_dir)) + working_dir.encode("utf-16-le")
    extra = b""
    if machine_id:
        mid = machine_id.encode("ascii")[:15].ljust(16, b"\x00")
        extra += struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0) + mid + b"\x00" * 64
    return hdr + linkinfo + strings + extra + b"\x00\x00\x00\x00"


# --------------------------------------------------------------------- MAM / LZXPRESS-Huffman
def _canonical_codes(lengths: list[int]) -> dict[int, tuple[int, int]]:
    codes, code, prev_len = {}, 0, 0
    for length, sym in sorted((ln, s) for s, ln in enumerate(lengths) if ln):
        code <<= (length - prev_len)
        codes[sym] = (code, length)
        code += 1
        prev_len = length
    return codes


def xpress_huffman_compress(data: bytes) -> bytes:
    """Literal-only LZXPRESS-Huffman per [MS-XCA] §2.1. Valid but not size-optimal;
    produces a stream any conforming decoder (incl. Windows) can decompress."""
    lengths = [0] * 512
    for s in range(255):
        lengths[s] = 8
    lengths[255] = 9
    lengths[256] = 9  # end-of-stream symbol
    codes = _canonical_codes(lengths)
    table = bytearray(256)
    for i in range(0, 512, 2):
        table[i // 2] = (lengths[i] & 0xF) | ((lengths[i + 1] & 0xF) << 4)
    out = bytearray()
    chunks = [data[i:i + 65536] for i in range(0, len(data), 65536)] or [b""]
    for ci, chunk in enumerate(chunks):
        bits = []
        for b in chunk:
            c, ln = codes[b]
            bits.extend((c >> (ln - 1 - k)) & 1 for k in range(ln))
        if ci == len(chunks) - 1:
            c, ln = codes[256]
            bits.extend((c >> (ln - 1 - k)) & 1 for k in range(ln))
        bits.extend([0] * ((-len(bits)) % 16 + 32))
        words = bytearray()
        for i in range(0, len(bits), 16):
            w = 0
            for bit in bits[i:i + 16]:
                w = (w << 1) | bit
            words += struct.pack("<H", w)
        out += table + words
    return bytes(out)


def mam(data: bytes) -> bytes:
    if len(data) > 65536:
        # Multi-chunk streams need exact bit-reader alignment between chunks; synthetic
        # prefetch files are well under 64 KiB, so only single-chunk output is produced.
        raise ValueError("synthetic MAM writer supports payloads up to 64 KiB")
    return b"MAM\x04" + struct.pack("<I", len(data)) + xpress_huffman_compress(data)


# --------------------------------------------------------------------- Prefetch (v30)
def prefetch_hash(device_path: str) -> int:
    """SCCA path hash, Vista+ algorithm (as documented in libscca), over the
    upper-cased UTF-16LE device path of the executable."""
    data = device_path.upper().encode("utf-16-le")
    h, i, n = 314159, 0, len(data)
    while i + 8 < n:
        v = data[i + 1] * 37
        for k in range(2, 7):
            v = (v + data[i + k]) * 37
        v += data[i] * 442596621
        v += data[i + 7]
        h = (v - h * 803794207) % 0x100000000
        i += 8
    while i < n:
        h = (37 * h + data[i]) % 0x100000000
        i += 1
    return h


def prefetch_v30(exe: str, device_exe_path: str, run_times: list[datetime], run_count: int,
                 referenced: list[str], volume_device: str, volume_serial: int, volume_created: datetime,
                 compressed: bool = True) -> bytes:
    exe_u = exe.upper()
    fn_blob = b"".join((s + "\x00").encode("utf-16-le") for s in referenced)
    metrics_off = 0x130
    metrics_cnt = len(referenced)
    metrics = bytearray()
    off = 0
    for s in referenced:
        metrics += struct.pack("<IIIIIIQ", 0, 0, 0, off, len(s), 0, 0)  # 32-byte v30 entries
        off += (len(s) + 1) * 2
    trace_off = metrics_off + len(metrics)
    fn_off = trace_off
    vol_off = fn_off + len(fn_blob)
    vol_off += (-vol_off) % 8
    dev = (volume_device + "\x00").encode("utf-16-le")
    vol_entry = struct.pack("<IIQI", 96, len(volume_device), ft(volume_created), volume_serial).ljust(96, b"\x00")
    vol_blob = vol_entry + dev
    total = vol_off + len(vol_blob)
    hdr = bytearray(metrics_off)
    struct.pack_into("<I4sII", hdr, 0, 30, b"SCCA", 0x11, total)
    name = exe_u.encode("utf-16-le")[:58]
    hdr[16:16 + len(name)] = name
    struct.pack_into("<I", hdr, 76, prefetch_hash(device_exe_path))
    struct.pack_into("<9I", hdr, 84, metrics_off, metrics_cnt, trace_off, 0, fn_off, len(fn_blob),
                     vol_off, 1, len(vol_blob))
    times = [ft(t) for t in sorted(run_times, reverse=True)[:8]] + [0] * 8
    struct.pack_into("<8Q", hdr, 0x80, *times[:8])
    struct.pack_into("<I", hdr, 0xD0, run_count)
    body = bytearray(hdr) + metrics
    body += b"\x00" * (fn_off - len(body)) + fn_blob
    body += b"\x00" * (vol_off - len(body)) + vol_blob
    return mam(bytes(body)) if compressed else bytes(body)


# --------------------------------------------------------------------- $I
def recycle_i_v2(original_path: str, size: int, deleted: datetime) -> bytes:
    p = (original_path + "\x00").encode("utf-16-le")
    return struct.pack("<QQQI", 2, size, ft(deleted), len(p) // 2) + p


# --------------------------------------------------------------------- Scheduled task
def task_xml(name: str, author: str, registered: datetime, command: str, arguments: str = "",
             trigger: str = "LogonTrigger", hidden: bool = False) -> bytes:
    xml = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Date>{registered:%Y-%m-%dT%H:%M:%S}</Date><Author>{author}</Author><URI>\\{name}</URI></RegistrationInfo>
  <Triggers><{trigger}><Enabled>true</Enabled></{trigger}></Triggers>
  <Settings><Hidden>{str(hidden).lower()}</Hidden><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec></Actions>
</Task>
"""
    return b"\xff\xfe" + xml.encode("utf-16-le")


# --------------------------------------------------------------------- Chromium History
CHROME_SCHEMA = """
CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0 NOT NULL,
  typed_count INTEGER DEFAULT 0 NOT NULL, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT, url INTEGER NOT NULL, visit_time INTEGER NOT NULL, from_visit INTEGER,
  transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER, visit_duration INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR NOT NULL, current_path LONGVARCHAR NOT NULL, target_path LONGVARCHAR NOT NULL,
  start_time INTEGER NOT NULL, received_bytes INTEGER NOT NULL, total_bytes INTEGER NOT NULL, state INTEGER NOT NULL,
  danger_type INTEGER NOT NULL, interrupt_reason INTEGER NOT NULL, hash BLOB NOT NULL, end_time INTEGER NOT NULL, opened INTEGER NOT NULL,
  last_access_time INTEGER NOT NULL, transient INTEGER NOT NULL, referrer VARCHAR NOT NULL, site_url VARCHAR NOT NULL,
  tab_url VARCHAR NOT NULL, tab_referrer_url VARCHAR NOT NULL, http_method VARCHAR NOT NULL, by_ext_id VARCHAR NOT NULL,
  by_ext_name VARCHAR NOT NULL, etag VARCHAR NOT NULL, last_modified VARCHAR NOT NULL, mime_type VARCHAR(255) NOT NULL,
  original_mime_type VARCHAR(255) NOT NULL);
CREATE TABLE downloads_url_chains(id INTEGER NOT NULL, chain_index INTEGER NOT NULL, url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index));
CREATE TABLE keyword_search_terms(keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL, term LONGVARCHAR NOT NULL, normalized_term LONGVARCHAR NOT NULL);
"""


def chromium_history(path: Path, visits: list[dict], downloads: list[dict], searches: list[dict] | None = None):
    """visits: {url,title,time,transition(0 link,1 typed)}; downloads: {url,target,start,end,size,mime,referrer}."""
    if path.exists():
        path.unlink()
    con = sqlite3.connect(path)
    con.executescript(CHROME_SCHEMA)
    con.execute("INSERT INTO meta VALUES('version','61'),('last_compatible_version','16')")
    url_ids = {}
    for v in sorted(visits, key=lambda x: x["time"]):
        if v["url"] not in url_ids:
            cur = con.execute("INSERT INTO urls(url,title,visit_count,typed_count,last_visit_time) VALUES(?,?,0,0,0)",
                              (v["url"], v.get("title", "")))
            url_ids[v["url"]] = cur.lastrowid
        uid = url_ids[v["url"]]
        con.execute("INSERT INTO visits(url,visit_time,from_visit,transition,visit_duration) VALUES(?,?,0,?,?)",
                    (uid, webkit(v["time"]), v.get("transition", 0) | 0x30000000, v.get("duration_us", 0)))
        con.execute("UPDATE urls SET visit_count=visit_count+1, typed_count=typed_count+?, last_visit_time=? WHERE id=?",
                    (1 if v.get("transition", 0) == 1 else 0, webkit(v["time"]), uid))
    for i, d in enumerate(downloads, 1):
        con.execute("INSERT INTO downloads VALUES(?,?,?,?,?,?,?,1,?,0,X'',?,?,?,0,?,'',?,'','GET','','','','',?,?)",
                    (i, f"5f0c3a51-0000-4000-8000-{i:012d}", d["target"], d["target"], webkit(d["start"]), d["size"], d["size"],
                     d.get("danger", 0), webkit(d["end"]), 1 if d.get("opened") else 0, webkit(d["end"]),
                     d.get("referrer", ""), d.get("referrer", ""), d.get("mime", "application/octet-stream"),
                     d.get("mime", "application/octet-stream")))
        con.execute("INSERT INTO downloads_url_chains VALUES(?,0,?)", (i, d["url"]))
    for s in searches or []:
        uid = url_ids.get(s["url"])
        if uid:
            con.execute("INSERT INTO keyword_search_terms VALUES(2,?,?,?)", (uid, s["term"], s["term"].lower()))
    con.commit()
    con.execute("VACUUM")
    con.close()
