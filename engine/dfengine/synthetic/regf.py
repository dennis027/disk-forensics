"""Minimal Windows registry hive (regf 1.5) writer."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11
HBIN_START = 0x1000


def _ft(dt: datetime) -> int:
    return int((dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)


@dataclass
class Key:
    name: str
    last_write: datetime
    values: list[tuple[str, int, bytes]] = field(default_factory=list)
    subkeys: dict[str, "Key"] = field(default_factory=dict)

    def key(self, path: str, last_write: datetime | None = None) -> "Key":
        """Get or create a descendant key ('A\\B\\C')."""
        k = self
        for part in [p for p in path.split("\\") if p]:
            if part.upper() not in {n.upper() for n in k.subkeys}:
                k.subkeys[part] = Key(part, last_write or k.last_write)
            k = next(v for n, v in k.subkeys.items() if n.upper() == part.upper())
        if last_write:
            k.last_write = last_write
        return k

    # value helpers
    def sz(self, name, s, expand=False):
        self.values.append((name, REG_EXPAND_SZ if expand else REG_SZ, (s + "\x00").encode("utf-16-le")))
        return self

    def dword(self, name, v):
        self.values.append((name, REG_DWORD, struct.pack("<I", v & 0xFFFFFFFF)))
        return self

    def qword(self, name, v):
        self.values.append((name, REG_QWORD, struct.pack("<Q", v)))
        return self

    def binary(self, name, b: bytes):
        self.values.append((name, REG_BINARY, b))
        return self

    def multi_sz(self, name, items):
        self.values.append((name, REG_MULTI_SZ, ("\x00".join(items) + "\x00\x00").encode("utf-16-le")))
        return self


def _lh_hash(name: str) -> int:
    h = 0
    for ch in name.upper():
        h = (h * 37 + ord(ch)) & 0xFFFFFFFF
    return h


class _Cells:
    def __init__(self):
        self.buf = bytearray(32)  # hbin header placeholder

    def alloc(self, size: int) -> int:
        total = (size + 4 + 7) & ~7
        off = len(self.buf)
        self.buf += struct.pack("<i", -total) + b"\x00" * (total - 4)
        return off  # relative to hive-bins start

    def put(self, off: int, data: bytes):
        self.buf[off + 4: off + 4 + len(data)] = data

    def cell(self, data: bytes) -> int:
        off = self.alloc(len(data))
        self.put(off, data)
        return off


def _name_bytes(name: str) -> tuple[bytes, bool]:
    try:
        return name.encode("ascii"), True
    except UnicodeEncodeError:
        return name.encode("utf-16-le"), False


def _sk(cells: _Cells) -> int:
    sd = struct.pack("<BBHIIII", 1, 0, 0x8000, 0, 0, 0, 0)  # empty self-relative descriptor
    off = cells.alloc(20 + len(sd))
    cells.put(off, b"sk" + struct.pack("<HIIII", 0, off, off, 1, len(sd)) + sd)
    return off


def _write_key(cells: _Cells, key: Key, parent: int, sk: int | None, root: bool) -> int:
    name_b, ascii_name = _name_bytes(key.name)
    nk = cells.alloc(0x4C + len(name_b))
    if sk is None:
        sk = _sk(cells)  # root nk must be the first cell of the first bin (as Windows writes it)
    # values
    vk_offsets, max_vname, max_vdata = [], 0, 0
    for vname, vtype, data in key.values:
        vn, vascii = _name_bytes(vname)
        max_vname, max_vdata = max(max_vname, len(vn)), max(max_vdata, len(data))
        if len(data) <= 4:
            dsize, doff = 0x80000000 | len(data), int.from_bytes(data.ljust(4, b"\x00"), "little")
        else:
            if len(data) > 16344:
                raise ValueError("big-data (db) values not supported by this writer")
            dsize, doff = len(data), cells.cell(data)
        vk_offsets.append(cells.cell(b"vk" + struct.pack("<HIIIHH", len(vn), dsize, doff, vtype, 1 if vascii else 0, 0) + vn))
    values_list = cells.cell(b"".join(struct.pack("<I", o) for o in vk_offsets)) if vk_offsets else 0xFFFFFFFF
    # subkeys (sorted case-insensitively, as Windows requires)
    children = sorted(key.subkeys.values(), key=lambda k: k.name.upper())
    child_offsets = [(_write_key(cells, c, nk, sk, False), c.name) for c in children]
    subkey_list = cells.cell(b"lh" + struct.pack("<H", len(child_offsets)) +
                             b"".join(struct.pack("<II", o, _lh_hash(n)) for o, n in child_offsets)) if child_offsets else 0xFFFFFFFF
    max_sub = max((len(_name_bytes(c.name)[0]) for c in children), default=0)
    flags = 0x20 if ascii_name else 0
    if root:
        flags |= 0x0C  # KEY_HIVE_ENTRY | KEY_NO_DELETE
    body = b"nk" + struct.pack(
        "<HQIIIIIIIIIIIIIIIHH", flags, _ft(key.last_write), 0, 0xFFFFFFFF if root else parent,
        len(children), 0, subkey_list, 0xFFFFFFFF, len(vk_offsets), values_list, sk, 0xFFFFFFFF,
        max_sub, 0, max_vname, max_vdata, 0, len(name_b), 0) + name_b
    cells.put(nk, body)
    return nk


def build_hive(root: Key, internal_name: str = "") -> bytes:
    cells = _Cells()
    root_off = _write_key(cells, root, 0, None, True)
    size = (len(cells.buf) + 4095) & ~4095
    free = size - len(cells.buf)
    if free:
        cells.buf += struct.pack("<i", free) + b"\x00" * (free - 4)  # trailing free cell
    struct.pack_into("<4sIIQI", cells.buf, 0, b"hbin", 0, size, 0, 0)
    base = bytearray(4096)
    struct.pack_into("<4sIIQIIIIIII", base, 0, b"regf", 1, 1, _ft(root.last_write), 1, 5, 0, 1, root_off, size, 1)
    nm = internal_name.encode("utf-16-le")[:64]
    base[48:48 + len(nm)] = nm
    csum = 0
    for i in range(0, 508, 4):
        csum ^= struct.unpack_from("<I", base, i)[0]
    struct.pack_into("<I", base, 508, csum if csum not in (0, 0xFFFFFFFF) else 1)
    return bytes(base) + bytes(cells.buf)
