"""Compute unallocated byte ranges of a file system (blkls equivalent).

* NTFS: the authoritative $Bitmap metadata file (MFT entry 6).
* FAT12/16/32: the File Allocation Table itself (cluster value 0 == free).
* Others: complement of all allocated runs discovered by the walker; reported
  with method="runs" so callers can surface that it is derived.
"""

from __future__ import annotations

import struct


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for s, e in sorted(ranges):
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def _bits_to_ranges(bitmap: bytes, nbits: int) -> list[tuple[int, int]]:
    """Return [start, end) index ranges of clear (free) bits; byte-level fast path
    so multi-terabyte bitmaps are processed in reasonable time."""
    free: list[tuple[int, int]] = []
    run_start = None
    nbytes = (nbits + 7) // 8
    bitmap = bitmap[:nbytes].ljust(nbytes, b"\x00")
    for bi, byte in enumerate(bitmap):
        base = bi * 8
        if byte == 0x00:
            if run_start is None:
                run_start = base
            continue
        if byte == 0xFF:
            if run_start is not None:
                free.append((run_start, base))
                run_start = None
            continue
        for bit in range(8):
            i = base + bit
            if i >= nbits:
                break
            used = byte & (1 << bit)
            if not used and run_start is None:
                run_start = i
            elif used and run_start is not None:
                free.append((run_start, i))
                run_start = None
    if run_start is not None:
        free.append((run_start, nbits))
    return [(s, min(e, nbits)) for s, e in free if s < nbits]


def ntfs_unallocated(fsw) -> list[tuple[int, int]]:
    bitmap = fsw.read_content(6, max_bytes=(fsw.block_count + 7) // 8)
    ranges = _bits_to_ranges(bitmap, fsw.block_count)
    bs = fsw.block_size
    return [(fsw.offset + s * bs, fsw.offset + e * bs) for s, e in ranges]


def fat_unallocated(fsw) -> list[tuple[int, int]]:
    boot = fsw.source.read(fsw.offset, 512)
    bps, spc, reserved, nfats, root_entries, total16, _media, fatsz16 = struct.unpack_from("<HBHBHHBH", boot, 11)
    total32 = struct.unpack_from("<I", boot, 32)[0]
    fatsz = fatsz16 or struct.unpack_from("<I", boot, 36)[0]
    total = total16 or total32
    root_sectors = ((root_entries * 32) + (bps - 1)) // bps
    first_data = reserved + nfats * fatsz + root_sectors
    clusters = (total - first_data) // spc
    fat = fsw.source.read(fsw.offset + reserved * bps, fatsz * bps)
    if fsw.fs_type == "FAT12":
        def entry(n):
            off = n + n // 2
            v = struct.unpack_from("<H", fat, off)[0]
            return v >> 4 if n & 1 else v & 0xFFF
    elif fsw.fs_type == "FAT16":
        def entry(n):
            return struct.unpack_from("<H", fat, n * 2)[0]
    else:
        def entry(n):
            return struct.unpack_from("<I", fat, n * 4)[0] & 0x0FFFFFFF
    ranges = []
    cluster_bytes = spc * bps
    data_start = fsw.offset + first_data * bps
    run = None
    for c in range(2, clusters + 2):
        free = entry(c) == 0
        if free and run is None:
            run = c
        elif not free and run is not None:
            ranges.append((data_start + (run - 2) * cluster_bytes, data_start + (c - 2) * cluster_bytes))
            run = None
    if run is not None:
        ranges.append((data_start + (run - 2) * cluster_bytes, data_start + clusters * cluster_bytes))
    return ranges


def runs_unallocated(fsw, entries) -> list[tuple[int, int]]:
    used = []
    bs = fsw.block_size
    for e in entries:
        if e.deleted:
            continue
        for r in e.runs:
            if not r.sparse:
                used.append((r.addr, r.addr + r.length))
    used = _merge(used)
    free, cur = [], 0
    # Block 0..first data block holds superblock/metadata on ext; treat group 0 head as used.
    for s, e in used:
        if s > cur:
            free.append((cur, s))
        cur = max(cur, e)
    if cur < fsw.block_count:
        free.append((cur, fsw.block_count))
    return [(fsw.offset + s * bs, fsw.offset + e * bs) for s, e in free if s > 0 or e > 1]


def unallocated_ranges(fsw, entries=None) -> tuple[str, list[tuple[int, int]]]:
    """Return (method, merged [start, end) image byte ranges)."""
    if fsw.is_ntfs:
        return "ntfs-$Bitmap", _merge(ntfs_unallocated(fsw))
    if fsw.fs_type in ("FAT12", "FAT16", "FAT32"):
        return "fat-table", _merge(fat_unallocated(fsw))
    if entries is None:
        entries = list(fsw.walk())
    return "allocated-runs-complement", _merge(runs_unallocated(fsw, entries))
