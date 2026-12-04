"""Volume-system (partition table) and file-system detection (mmls/fsstat equivalent)."""

from __future__ import annotations

from dataclasses import asdict, dataclass

import pytsk3

VS_NAMES = {
    pytsk3.TSK_VS_TYPE_DOS: "DOS/MBR",
    pytsk3.TSK_VS_TYPE_GPT: "GPT",
    pytsk3.TSK_VS_TYPE_BSD: "BSD",
    pytsk3.TSK_VS_TYPE_SUN: "Sun VTOC",
    pytsk3.TSK_VS_TYPE_MAC: "Apple Partition Map",
}

FS_NAMES = {}
for _name in dir(pytsk3):
    if _name.startswith("TSK_FS_TYPE_") and _name not in ("TSK_FS_TYPE_DETECT", "TSK_FS_TYPE_UNSUPP"):
        FS_NAMES[getattr(pytsk3, _name)] = _name.removeprefix("TSK_FS_TYPE_")

# File systems whose deleted-content recovery TSK handles meaningfully.
DELETED_CONTENT_SUPPORT = {
    "NTFS": "full",       # MFT records + runlists survive deletion
    "FAT12": "partial",   # cluster chain wiped; TSK assumes contiguous allocation
    "FAT16": "partial",
    "FAT32": "partial",
    "EXFAT": "partial",
    "EXT2": "partial",
    "EXT3": "metadata",   # block pointers zeroed on delete
    "EXT4": "metadata",   # extent tree zeroed on delete
}


@dataclass
class VolumeRecord:
    index: int
    slot: int | None
    start_sector: int
    length_sectors: int
    sector_size: int
    description: str
    allocated: bool
    is_meta: bool
    fs_type: str | None = None
    fs_label: str | None = None
    fs_serial: str | None = None
    fs_block_size: int | None = None
    fs_block_count: int | None = None
    analysis_status: str = "OK"
    status_reason: str = ""

    @property
    def offset(self) -> int:
        return self.start_sector * self.sector_size

    def as_dict(self):
        d = asdict(self)
        d["offset"] = self.offset
        return d


def fs_type_name(fs: pytsk3.FS_Info) -> str:
    raw = FS_NAMES.get(fs.info.ftype, f"TYPE_{int(fs.info.ftype)}")
    # Normalise TSK detail names: FAT32 → FAT32, EXT4 → EXT4, NTFS → NTFS
    return raw.replace("_DETECT", "")


def probe_fs(img, offset: int) -> tuple[pytsk3.FS_Info | None, str]:
    try:
        return pytsk3.FS_Info(img, offset=offset), ""
    except Exception as exc:  # TSK raises IOError for unknown/corrupt FS
        return None, str(exc).strip().splitlines()[0] if str(exc).strip() else "no recognised file system"


def _fs_label(fs, img=None, offset: int = 0) -> str | None:
    """Volume label: NTFS $VOLUME_NAME attribute, FAT/exFAT boot-sector label."""
    name = fs_type_name(fs)
    try:
        if name == "NTFS":
            f = fs.open_meta(inode=3)  # $Volume
            for attr in f:
                if int(attr.info.type) == 0x60:  # $VOLUME_NAME
                    data = f.read_random(0, attr.info.size, attr.info.type, attr.info.id)
                    return data.decode("utf-16-le", "replace") or None
        if img is not None and name.startswith("FAT"):
            boot = img.read(offset, 512)
            raw = boot[0x47:0x52] if name == "FAT32" else boot[0x2B:0x36]
            label = raw.decode("ascii", "replace").strip()
            return label if label and label != "NO NAME" else None
    except Exception:
        return None
    return None


def fs_serial(fs_type: str, img, offset: int) -> str | None:
    """Volume serial as Windows displays it (XXXX-XXXX), read from the boot sector."""
    if img is None:
        return None
    try:
        boot = img.read(offset, 512)
        if fs_type == "NTFS":
            v = int.from_bytes(boot[0x48:0x50], "little")
            return f"{v & 0xFFFFFFFF:08X}"[:4] + "-" + f"{v & 0xFFFFFFFF:08X}"[4:]
        if fs_type == "FAT32":
            v = int.from_bytes(boot[0x43:0x47], "little")
        elif fs_type in ("FAT12", "FAT16"):
            v = int.from_bytes(boot[0x27:0x2B], "little")
        elif fs_type == "EXFAT":
            v = int.from_bytes(boot[0x64:0x68], "little")
        else:
            return None
        return f"{v:08X}"[:4] + "-" + f"{v:08X}"[4:]
    except Exception:
        return None


def describe_fs(fs, img=None, offset: int = 0) -> dict:
    name = fs_type_name(fs)
    return {
        "fs_type": name,
        "fs_serial": fs_serial(name, img, offset),
        "fs_label": _fs_label(fs, img, offset),
        "fs_block_size": int(fs.info.block_size),
        "fs_block_count": int(fs.info.block_count),
    }


def analyze_volumes(source) -> tuple[str | None, list[VolumeRecord]]:
    """Return (volume-system type, volumes). Images with no partition table are
    reported as a single volume spanning the image if a file system is present."""
    img = source.img
    try:
        vs = pytsk3.Volume_Info(img)
    except Exception:
        vs = None

    records: list[VolumeRecord] = []
    if vs is None:
        sector = source.sector_size
        fs, reason = probe_fs(img, 0)
        rec = VolumeRecord(
            index=0, slot=None, start_sector=0, length_sectors=source.size // sector,
            sector_size=sector, description="Whole image (no partition table)",
            allocated=True, is_meta=False,
        )
        if fs:
            for k, v in describe_fs(fs, img, 0).items():
                setattr(rec, k, v)
        else:
            rec.analysis_status = "UNSUPPORTED"
            rec.status_reason = f"No partition table and no supported file system at offset 0 ({reason})"
        return None, [rec]

    bs = int(vs.info.block_size)
    vs_type = VS_NAMES.get(vs.info.vstype, f"TYPE_{int(vs.info.vstype)}")
    for i, part in enumerate(vs):
        flags = int(part.flags)
        allocated = bool(flags & pytsk3.TSK_VS_PART_FLAG_ALLOC)
        is_meta = bool(flags & pytsk3.TSK_VS_PART_FLAG_META)
        desc = part.desc.decode("utf-8", "replace") if isinstance(part.desc, bytes) else str(part.desc)
        rec = VolumeRecord(
            index=i, slot=int(part.slot_num) if allocated else None,
            start_sector=int(part.start), length_sectors=int(part.len), sector_size=bs,
            description=desc, allocated=allocated, is_meta=is_meta,
        )
        if allocated and not is_meta:
            fs, reason = probe_fs(img, rec.offset)
            if fs:
                for k, v in describe_fs(fs, img, rec.offset).items():
                    setattr(rec, k, v)
                if rec.fs_type == "APFS":
                    rec.analysis_status = "PARTIAL"
                    rec.status_reason = "APFS support in pytsk3 is experimental; results may be incomplete."
            else:
                rec.analysis_status = "UNSUPPORTED"
                rec.status_reason = f"No supported file system detected ({reason})"
        elif is_meta:
            rec.analysis_status = "OK"
            rec.status_reason = "Partition-table metadata"
        else:
            rec.analysis_status = "OK"
            rec.status_reason = "Unallocated space (candidate for carving)"
        records.append(rec)
    return vs_type, records


def open_fs(source, offset: int) -> pytsk3.FS_Info:
    return pytsk3.FS_Info(source.img, offset=offset)
