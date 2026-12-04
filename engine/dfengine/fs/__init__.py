"""File-system enumeration and content access (fls/istat/icat equivalents)."""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone

import pytsk3

from ..volumes import fs_type_name

NTFS_SI = 0x10
NTFS_FN = 0x30
NTFS_DATA = 0x80

FILETIME_EPOCH_DELTA = 116444736000000000


def filetime_to_dt(ft: int) -> datetime | None:
    if not ft or ft < FILETIME_EPOCH_DELTA or ft > 0x7FFFFFFFFFFFFFFF:
        return None
    us = (ft - FILETIME_EPOCH_DELTA) // 10
    try:
        return datetime.fromtimestamp(us / 1_000_000, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def unix_to_dt(sec: int, nano: int = 0) -> datetime | None:
    if not sec or sec <= 0:
        return None
    try:
        return datetime.fromtimestamp(sec + nano / 1e9, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


META_TYPES = {
    int(pytsk3.TSK_FS_META_TYPE_REG): "FILE",
    int(pytsk3.TSK_FS_META_TYPE_DIR): "DIR",
    int(pytsk3.TSK_FS_META_TYPE_LNK): "LINK",
    int(pytsk3.TSK_FS_META_TYPE_VIRT): "VIRTUAL",
    int(pytsk3.TSK_FS_META_TYPE_VIRT_DIR): "VIRTUAL_DIR",
    int(pytsk3.TSK_FS_META_TYPE_FIFO): "FIFO",
    int(pytsk3.TSK_FS_META_TYPE_CHR): "CHAR",
    int(pytsk3.TSK_FS_META_TYPE_BLK): "BLOCK",
    int(pytsk3.TSK_FS_META_TYPE_SOCK): "SOCKET",
}

FILE_ATTR_HIDDEN = 0x2
FILE_ATTR_SYSTEM = 0x4


@dataclass
class Run:
    addr: int   # file-system block address
    length: int  # blocks
    sparse: bool = False


@dataclass
class Stream:
    name: str
    attr_type: int
    attr_id: int
    size: int
    resident: bool


@dataclass
class Entry:
    meta_addr: int | None
    meta_seq: int | None
    parent_meta_addr: int | None
    name: str
    path: str
    entry_type: str
    size: int
    name_allocated: bool
    meta_allocated: bool
    deleted: bool
    orphan: bool
    hidden: bool = False
    system: bool = False
    times: dict = field(default_factory=dict)       # si_/fs_ times (UTC datetimes)
    fn_times: dict = field(default_factory=dict)    # NTFS $FILE_NAME times
    file_attributes: int | None = None
    mode: int | None = None
    uid: int | None = None
    gid: int | None = None
    streams: list[Stream] = field(default_factory=list)
    runs: list[Run] = field(default_factory=list)
    resident: bool = False
    local_time_fs: bool = False  # FAT stores local time; TSK interpreted it as UTC


def _decode(b) -> str:
    if isinstance(b, bytes):
        return b.decode("utf-8", "replace")
    return str(b)


def _parse_si(data: bytes) -> tuple[dict, int | None]:
    if len(data) < 36:
        return {}, None
    cr, mo, mc, ac, flags = struct.unpack_from("<QQQQI", data, 0)
    return {
        "created": filetime_to_dt(cr), "modified": filetime_to_dt(mo),
        "changed": filetime_to_dt(mc), "accessed": filetime_to_dt(ac),
    }, flags


def _parse_fn(data: bytes) -> dict:
    if len(data) < 66:
        return {}
    _parent, cr, mo, mc, ac = struct.unpack_from("<QQQQQ", data, 0)
    return {
        "created": filetime_to_dt(cr), "modified": filetime_to_dt(mo),
        "changed": filetime_to_dt(mc), "accessed": filetime_to_dt(ac),
    }


def _meta_times(meta) -> dict:
    return {
        "created": unix_to_dt(meta.crtime, getattr(meta, "crtime_nano", 0)),
        "modified": unix_to_dt(meta.mtime, getattr(meta, "mtime_nano", 0)),
        "changed": unix_to_dt(meta.ctime, getattr(meta, "ctime_nano", 0)),
        "accessed": unix_to_dt(meta.atime, getattr(meta, "atime_nano", 0)),
    }


class FileSystem:
    """Wrapper around an opened TSK file system on a read-only image."""

    def __init__(self, source, offset: int):
        self.source = source
        self.offset = offset
        self.fs = pytsk3.FS_Info(source.img, offset=offset)
        self.fs_type = fs_type_name(self.fs)
        self.block_size = int(self.fs.info.block_size)
        self.block_count = int(self.fs.info.block_count)
        self.is_ntfs = self.fs_type == "NTFS"
        self.is_fat = self.fs_type.startswith("FAT") or self.fs_type == "EXFAT"

    # ---------------------------------------------------------------- walking
    def walk(self, max_entries: int | None = None, progress=None) -> Iterator[Entry]:
        """Depth-first walk from the root, including deleted names and orphans."""
        root = self.fs.open_dir(path="/")
        root_addr = int(self.fs.info.root_inum)
        yield self._root_entry(root_addr)
        visited_dirs: set[int] = {root_addr}
        stack: list[tuple[pytsk3.Directory, str, int, bool]] = [(root, "", root_addr, False)]
        count = 1
        while stack:
            directory, parent_path, parent_addr, parent_orphan = stack.pop()
            try:
                items = list(directory)
            except Exception:
                continue
            for f in items:
                name_info = f.info.name
                if name_info is None:
                    continue
                name = _decode(name_info.name)
                if name in (".", ".."):
                    continue
                entry = self._entry_from(f, parent_path, parent_addr, parent_orphan)
                if entry is None:
                    continue
                # NTFS MFT records 12-23 are reserved for system use and are pre-formatted but
                # unused on most volumes. TSK lists them under $OrphanFiles as unallocated;
                # they were never user files, so reporting them as "deleted" would be wrong.
                if (self.is_ntfs and entry.orphan and entry.meta_addr is not None
                        and 12 <= entry.meta_addr <= 23 and entry.size == 0):
                    continue
                count += 1
                yield entry
                if progress and count % 2000 == 0:
                    progress(count)
                if max_entries and count >= max_entries:
                    return
                if entry.entry_type in ("DIR", "VIRTUAL_DIR") and entry.meta_addr is not None:
                    # Do not descend through deleted directory names whose metadata has been
                    # reallocated: their children belong to some other directory.
                    if entry.deleted and entry.meta_allocated:
                        continue
                    if entry.meta_addr in visited_dirs:
                        continue
                    visited_dirs.add(entry.meta_addr)
                    try:
                        sub = f.as_directory()
                    except Exception:
                        continue
                    stack.append((sub, entry.path, entry.meta_addr, entry.orphan or name == "$OrphanFiles"))
        if progress:
            progress(count)

    def _root_entry(self, root_addr: int) -> Entry:
        f = self.fs.open_meta(inode=root_addr)
        e = Entry(
            meta_addr=root_addr, meta_seq=None, parent_meta_addr=None, name="", path="/",
            entry_type="DIR", size=int(f.info.meta.size), name_allocated=True,
            meta_allocated=True, deleted=False, orphan=False,
        )
        self._fill_meta(f, e)
        return e

    def _entry_from(self, f, parent_path: str, parent_addr: int, parent_orphan: bool) -> Entry | None:
        name_info = f.info.name
        meta = f.info.meta
        name = _decode(name_info.name)
        path = f"{parent_path}/{name}"
        name_alloc = bool(int(name_info.flags) & int(pytsk3.TSK_FS_NAME_FLAG_ALLOC))
        if meta is None and not name_alloc and self.is_ntfs:
            f, meta = self._freed_record(f, name_info)
        meta_alloc = bool(meta is not None and int(meta.flags) & int(pytsk3.TSK_FS_META_FLAG_ALLOC))
        etype = "UNKNOWN"
        if meta is not None:
            etype = META_TYPES.get(int(meta.type), "OTHER")
        elif int(name_info.type) == int(pytsk3.TSK_FS_NAME_TYPE_DIR):
            etype = "DIR"
        elif int(name_info.type) == int(pytsk3.TSK_FS_NAME_TYPE_REG):
            etype = "FILE"
        e = Entry(
            meta_addr=int(name_info.meta_addr) if name_info.meta_addr is not None else None,
            meta_seq=int(getattr(name_info, "meta_seq", 0) or 0) or None,
            parent_meta_addr=parent_addr, name=name, path=path, entry_type=etype,
            size=int(meta.size) if meta is not None else 0,
            name_allocated=name_alloc, meta_allocated=meta_alloc,
            deleted=not name_alloc or (meta is not None and not meta_alloc),
            orphan=parent_orphan,
            local_time_fs=self.is_fat,
        )
        if name.startswith(".") and not self.is_ntfs:
            e.hidden = True
        if meta is not None:
            self._fill_meta(f, e)
        return e

    def _freed_record(self, f, name_info):
        """Re-attach a deleted NTFS name to its MFT record.

        Deleting a file frees its MFT record and increments the record's sequence number, so
        the stale index entry (sequence N) no longer matches the record (N + 1) and TSK leaves
        the name without metadata. If the record is unallocated and exactly one sequence ahead,
        it is the record this name was deleted from: nothing reused it since. Anything else
        (allocated, or further ahead) belongs to another file and is not attached.
        """
        addr, seq = name_info.meta_addr, int(getattr(name_info, "meta_seq", 0) or 0)
        if addr is None or not seq:
            return f, None
        try:
            rec = self.fs.open_meta(inode=int(addr))
        except Exception:
            return f, None
        meta = rec.info.meta
        if meta is None or int(meta.flags) & int(pytsk3.TSK_FS_META_FLAG_ALLOC):
            return f, None
        if (int(meta.seq) - seq) & 0xFFFF != 1:
            return f, None
        return rec, meta

    def _fill_meta(self, f, e: Entry) -> None:
        meta = f.info.meta
        e.times = _meta_times(meta)
        e.mode = int(meta.mode) if meta.mode is not None else None
        e.uid = int(meta.uid) if meta.uid is not None else None
        e.gid = int(meta.gid) if meta.gid is not None else None
        try:
            attrs = list(f)
        except Exception:
            attrs = []
        for attr in attrs:
            atype = int(attr.info.type)
            aname = _decode(attr.info.name) if attr.info.name else ""
            resident = not bool(int(attr.info.flags) & int(pytsk3.TSK_FS_ATTR_NONRES))
            if self.is_ntfs and atype == NTFS_SI:
                data = self._read_attr(f, attr, 72)
                times, flags = _parse_si(data)
                if times:
                    e.times = times
                if flags is not None:
                    e.file_attributes = flags
                    e.hidden = bool(flags & FILE_ATTR_HIDDEN)
                    e.system = bool(flags & FILE_ATTR_SYSTEM)
            elif self.is_ntfs and atype == NTFS_FN and not e.fn_times:
                e.fn_times = _parse_fn(self._read_attr(f, attr, 66 + 512))
            elif (self.is_ntfs and atype == NTFS_DATA) or (not self.is_ntfs and atype in (
                    int(pytsk3.TSK_FS_ATTR_TYPE_DEFAULT), int(pytsk3.TSK_FS_ATTR_TYPE_UNIX_EXTENT),
                    int(pytsk3.TSK_FS_ATTR_TYPE_UNIX_INDIR))):
                if aname and aname != "$Data":
                    e.streams.append(Stream(aname, atype, int(attr.info.id), int(attr.info.size), resident))
                    continue
                if resident:
                    e.resident = True
                else:
                    for run in attr:
                        if int(run.len) <= 0:
                            continue
                        sparse = bool(int(run.flags) & int(pytsk3.TSK_FS_ATTR_RUN_FLAG_SPARSE)) or bool(
                            int(run.flags) & int(pytsk3.TSK_FS_ATTR_RUN_FLAG_FILLER))
                        e.runs.append(Run(int(run.addr), int(run.len), sparse))

    @staticmethod
    def _read_attr(f, attr, limit: int) -> bytes:
        try:
            size = min(int(attr.info.size), limit)
            return f.read_random(0, size, attr.info.type, attr.info.id)
        except Exception:
            return b""

    # ---------------------------------------------------------------- content
    def open_meta(self, meta_addr: int):
        return self.fs.open_meta(inode=meta_addr)

    def iter_content(self, meta_addr: int, stream: str | None = None, chunk: int = 1024 * 1024,
                     max_bytes: int | None = None) -> Iterator[bytes]:
        """Stream a file's content (default data stream or a named ADS)."""
        f = self.open_meta(meta_addr)
        atype, aid, size = None, None, int(f.info.meta.size)
        if stream:
            for attr in f:
                if attr.info.name and _decode(attr.info.name) == stream:
                    atype, aid, size = attr.info.type, attr.info.id, int(attr.info.size)
                    break
            else:
                raise FileNotFoundError(f"stream {stream!r} not found")
        if max_bytes is not None:
            size = min(size, max_bytes)
        off = 0
        while off < size:
            n = min(chunk, size - off)
            if atype is None:
                data = f.read_random(off, n)
            else:
                data = f.read_random(off, n, atype, aid)
            if not data:
                break
            yield data
            off += len(data)

    def read_content(self, meta_addr: int, max_bytes: int, stream: str | None = None) -> bytes:
        return b"".join(self.iter_content(meta_addr, stream=stream, max_bytes=max_bytes))

    def read_range(self, meta_addr: int, offset: int, length: int, stream: str | None = None) -> bytes:
        f = self.open_meta(meta_addr)
        if stream:
            for attr in f:
                if attr.info.name and _decode(attr.info.name) == stream:
                    end = min(int(attr.info.size), offset + length)
                    return f.read_random(offset, max(0, end - offset), attr.info.type, attr.info.id) if end > offset else b""
            raise FileNotFoundError(stream)
        end = min(int(f.info.meta.size), offset + length)
        if end <= offset:
            return b""
        return f.read_random(offset, end - offset)

    def block_to_image_offset(self, block: int) -> int:
        return self.offset + block * self.block_size
