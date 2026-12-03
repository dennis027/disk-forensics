"""Windows Prefetch (.pf) parser: formats 17 (XP), 23 (Vista/7), 26 (8.1), 30/31 (10/11).

Windows 10+ prefetch is wrapped in MAM (LZXPRESS-Huffman) compression; it is
decompressed with dissect.util so it can be analysed on Linux.
"""

from __future__ import annotations

import struct

from ..timeutil import filetime, iso
from . import ArtifactRecord, ParseOutcome, TimelineHint

PARSER_VERSION = "1.0"


def decompress_mam(data: bytes) -> bytes:
    if data[:3] != b"MAM":
        return data
    sig, size = struct.unpack_from("<II", data, 0)
    from dissect.util.compression import lzxpress_huffman

    out = lzxpress_huffman.decompress(data[8:])
    return out[:size]


def parse_prefetch(data: bytes, ctx=None) -> ParseOutcome:
    out = ParseOutcome("prefetch", PARSER_VERSION)
    compressed = data[:3] == b"MAM"
    try:
        data = decompress_mam(data)
    except Exception as exc:
        out.fail(f"MAM decompression failed: {exc}")
        return out
    if len(data) < 0x100 or data[4:8] != b"SCCA":
        out.fail("not a prefetch file (SCCA signature missing)")
        return out
    version = struct.unpack_from("<I", data, 0)[0]
    exe = data[16:76].decode("utf-16-le", "ignore").split("\x00", 1)[0]
    pf_hash = f"{struct.unpack_from('<I', data, 76)[0]:08X}"
    (metrics_off, metrics_cnt, trace_off, trace_cnt, fn_off, fn_size,
     vol_off, vol_cnt, vol_size) = struct.unpack_from("<9I", data, 84)

    if version == 17:
        times = [struct.unpack_from("<Q", data, 0x78)[0]]
        run_count = struct.unpack_from("<I", data, 0x90)[0]
    elif version == 23:
        times = [struct.unpack_from("<Q", data, 0x80)[0]]
        run_count = struct.unpack_from("<I", data, 0x98)[0]
    elif version in (26, 30, 31):
        times = list(struct.unpack_from("<8Q", data, 0x80))
        # Windows 10 variant 2 moved the run count (header size 0x128 instead of 0x130)
        run_count = struct.unpack_from("<I", data, 0xC8 if (version >= 30 and metrics_off == 0x128) else 0xD0)[0]
    else:
        out.fail(f"unsupported prefetch version {version}")
        return out

    last_runs = [t for t in (filetime(x) for x in times) if t]
    files = []
    if 0 < fn_off < len(data) and fn_size:
        blob = data[fn_off:fn_off + fn_size]
        files = [s for s in blob.decode("utf-16-le", "ignore").split("\x00") if s][:2000]

    volumes = []
    for i in range(min(vol_cnt, 16)):
        base = vol_off + i * (40 if version == 17 else 104 if version in (23, 26) else 96)
        if base + 20 > len(data):
            break
        dp_off, dp_len, created, serial = struct.unpack_from("<IIQI", data, base)
        path = data[vol_off + dp_off: vol_off + dp_off + dp_len * 2].decode("utf-16-le", "ignore")
        volumes.append({"device_path": path, "serial": f"{serial:08X}", "created": iso(filetime(created))})

    rec = {
        "executable": exe, "prefetch_hash": pf_hash, "format_version": version, "mam_compressed": compressed,
        "run_count": run_count, "last_run_times": [iso(t) for t in last_runs],
        "referenced_files": files, "volumes": volumes,
    }
    hints = [TimelineHint(t, "Prefetch Last Run" if i == 0 else f"Prefetch Previous Run #{i}", "EXECUTION",
                          f"{exe} executed (run count {run_count})") for i, t in enumerate(last_runs)]
    out.records.append(ArtifactRecord("PREFETCH", f"{exe} — {run_count} run(s), last {iso(last_runs[0]) if last_runs else '?'}",
                                      rec, primary_ts=last_runs[0] if last_runs else None, timeline=hints))
    return out
