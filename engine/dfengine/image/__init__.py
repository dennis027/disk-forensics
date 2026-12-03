"""Unified, read-only access to forensic images (RAW/DD/IMG and EWF/E01)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import pytsk3

RAW_FORMATS = {"RAW", "DD", "IMG"}
EWF_FORMATS = {"E01"}
SUPPORTED_FORMATS = RAW_FORMATS | EWF_FORMATS | {"AFF4"}


class ImageError(Exception):
    pass


class UnsupportedFormat(ImageError):
    pass


def detect_format(path: str | Path) -> str:
    """Identify the container format from the file signature, not the extension."""
    with open(path, "rb") as fh:
        head = fh.read(8)
    if head.startswith(b"EVF\x09\x0d\x0a\xff\x00") or head.startswith(b"LVF\x09\x0d\x0a\xff\x00"):
        return "E01"
    if head.startswith(b"EVF2\r\n\x81\x00"):
        return "E01"  # Ex01; libewf reads it
    if head.startswith(b"PK\x03\x04"):
        # AFF4 standard containers are ZIP64 archives with an information.turtle member.
        return "AFF4"
    return "RAW"


def ewf_segments(first_segment: str | Path) -> list[str]:
    """All segment files of an EWF set, in order (E01, E02, ... EAA, ...)."""
    import pyewf

    return list(pyewf.glob(str(first_segment)))


def raw_segments(first: str | Path) -> list[str]:
    """Split RAW images (image.001, image.002, ...)."""
    p = Path(first)
    m = re.fullmatch(r"(.*)\.(\d{3})", p.name)
    if not m:
        return [str(p)]
    stem, width = m.group(1), len(m.group(2))
    out, i = [], int(m.group(2))
    while True:
        candidate = p.with_name(f"{stem}.{i:0{width}d}")
        if not candidate.exists():
            break
        out.append(str(candidate))
        i += 1
    return out


class EWFImgInfo(pytsk3.Img_Info):
    """pytsk3 image backed by a pyewf handle (opened read-only)."""

    def __init__(self, ewf_handle):
        self._ewf = ewf_handle
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def close(self):
        self._ewf.close()

    def read(self, offset, size):
        self._ewf.seek(offset)
        return self._ewf.read(size)

    def get_size(self):
        return self._ewf.get_media_size()


@dataclass
class ImageSource:
    """An opened image. Use as a context manager; all access is read-only."""

    paths: list[str]
    fmt: str
    img: pytsk3.Img_Info
    size: int
    sector_size: int = 512
    metadata: dict = field(default_factory=dict)

    def read(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0:
            raise ValueError("negative offset/length")
        if offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        return self.img.read(offset, length)

    def iter_chunks(self, chunk_size: int = 4 * 1024 * 1024, start: int = 0, end: int | None = None):
        end = self.size if end is None else min(end, self.size)
        pos = start
        while pos < end:
            n = min(chunk_size, end - pos)
            data = self.read(pos, n)
            if not data:
                break
            yield pos, data
            pos += len(data)

    def close(self):
        try:
            self.img.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _ewf_metadata(handle) -> dict:
    meta = {}
    for key in (
        "case_number", "description", "examiner_name", "evidence_number", "notes",
        "acquiry_date", "system_date", "acquiry_operating_system", "acquiry_software",
        "acquiry_software_version", "model", "serial_number",
    ):
        try:
            v = handle.get_header_value(key)
        except Exception:
            v = None
        if v:
            meta[key] = v
    hashes = {}
    for key in ("MD5", "SHA1", "SHA256"):
        try:
            v = handle.get_hash_value(key)
        except Exception:
            v = None
        if v:
            hashes[key.lower()] = v.lower()
    meta["stored_hashes"] = hashes
    try:
        meta["bytes_per_sector"] = handle.get_bytes_per_sector()
    except Exception:
        pass
    return meta


def open_image(path: str | Path, fmt: str | None = None) -> ImageSource:
    """Open an image read-only. `path` is the first segment for split sets."""
    path = str(path)
    if not os.path.isfile(path):
        raise ImageError(f"image not found: {path}")
    fmt = (fmt or detect_format(path)).upper()
    if fmt in RAW_FORMATS:
        segs = raw_segments(path)
        img = pytsk3.Img_Info(segs[0]) if len(segs) == 1 else pytsk3.Img_Info(segs)
        return ImageSource(paths=segs, fmt=fmt, img=img, size=img.get_size())
    if fmt in EWF_FORMATS:
        import pyewf

        segs = ewf_segments(path)
        handle = pyewf.handle()
        handle.open(segs, "r")  # read-only access mode
        meta = _ewf_metadata(handle)
        img = EWFImgInfo(handle)
        return ImageSource(
            paths=segs, fmt="E01", img=img, size=handle.get_media_size(),
            sector_size=meta.get("bytes_per_sector", 512), metadata=meta,
        )
    if fmt == "AFF4":
        raise UnsupportedFormat(
            "AFF4 containers are not supported in this build: the available Python "
            "AFF4 library (pyaff4) is unmaintained and failed compatibility testing "
            "(see docs/adr/0002-aff4.md). Convert with an AFF4-capable tool to RAW or E01."
        )
    raise UnsupportedFormat(f"unknown image format {fmt}")
