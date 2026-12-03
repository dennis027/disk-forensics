"""Header/footer and structure-aware file carving over unallocated space.

Carvers walk the internal structure of each format (JPEG segments, PNG chunks
with CRCs, GIF blocks, ZIP end-of-central-directory, SQLite page count) rather
than blindly matching footers. That yields exact lengths and lets us tell a
complete file from a truncated or fragmented one.
"""

from __future__ import annotations

import io
import re
import struct
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

Reader = Callable[[int, int], bytes]

MB = 1024 * 1024


@dataclass
class CarveResult:
    file_type: str
    extension: str
    image_offset: int
    length: int
    complete: bool
    validation: str = "UNKNOWN"   # VALID / PARTIAL / CORRUPT / UNKNOWN
    confidence: str = "LOW"       # HIGH / MEDIUM / LOW
    reasons: list[str] = field(default_factory=list)
    header_hex: str = ""


# ---------------------------------------------------------------- per-format end finders
def _jpeg_scan_entropy(read: Reader, pos: int, limit: int) -> int | None:
    """Return the offset of the first real marker after entropy-coded data."""
    while pos < limit:
        buf = read(pos, min(256 * 1024, limit - pos))
        if not buf:
            return None
        i = 0
        while True:
            i = buf.find(b"\xff", i)
            if i < 0 or i + 1 >= len(buf):
                break
            nxt = buf[i + 1]
            if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                i += 1
                continue
            return pos + i
        adv = len(buf) - 1 if buf.endswith(b"\xff") else len(buf)
        pos += max(1, adv)
    return None


def _jpeg_end(read: Reader, start: int, limit: int) -> tuple[int | None, list[str]]:
    pos = start + 2
    while pos + 2 <= limit:
        hdr = read(pos, 4)
        if len(hdr) < 2 or hdr[0] != 0xFF:
            if pos == start + 2:
                return None, ["invalid JPEG: no marker after SOI"]
            return None, [f"JPEG structure ends at +{pos - start} (truncated or overwritten)"]
        marker = hdr[1]
        if marker == 0xFF:
            pos += 1
            continue
        if marker == 0xD9:
            return pos + 2, []
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if len(hdr) < 4:
            break
        seglen = struct.unpack(">H", hdr[2:4])[0]
        if seglen < 2:
            return None, ["invalid JPEG segment length"]
        pos += 2 + seglen
        if marker == 0xDA:
            nxt = _jpeg_scan_entropy(read, pos, limit)
            if nxt is None:
                break
            pos = nxt
    return None, ["JPEG end-of-image marker not found within the contiguous unallocated run"]


def _png_end(read: Reader, start: int, limit: int) -> tuple[int | None, list[str]]:
    pos = start + 8
    reasons = []
    while pos + 12 <= limit:
        hdr = read(pos, 8)
        if len(hdr) < 8:
            break
        length, ctype = struct.unpack(">I4s", hdr)
        if length > 64 * MB or not ctype.isalpha():
            if pos == start + 8:
                return None, ["invalid PNG: first chunk is not a valid IHDR"]
            return None, reasons + [f"PNG structure ends at +{pos - start} (truncated or overwritten)"]
        if pos + 12 + length > limit:
            return None, [f"PNG chunk {ctype.decode('latin1')} extends past the unallocated run"]
        body = read(pos + 4, 4 + length)
        crc = struct.unpack(">I", read(pos + 8 + length, 4))[0]
        if zlib.crc32(body) & 0xFFFFFFFF != crc:
            reasons.append(f"CRC mismatch in chunk {ctype.decode('latin1')}")
        pos += 12 + length
        if ctype == b"IEND":
            return pos, reasons
    return None, reasons + ["PNG IEND chunk not found"]


def _gif_end(read: Reader, start: int, limit: int) -> tuple[int | None, list[str]]:
    lsd = read(start + 6, 7)
    if len(lsd) < 7:
        return None, ["truncated GIF header"]
    flags = lsd[4]
    pos = start + 13
    if flags & 0x80:
        pos += 3 * (2 ** ((flags & 7) + 1))

    def skip_subblocks(p):
        while p < limit:
            n = read(p, 1)
            if not n:
                return None
            p += 1
            if n[0] == 0:
                return p
            p += n[0]
        return None

    while pos < limit:
        b = read(pos, 1)
        if not b:
            break
        if b[0] == 0x3B:
            return pos + 1, []
        if b[0] == 0x21:
            pos = skip_subblocks(pos + 2)
        elif b[0] == 0x2C:
            desc = read(pos + 1, 9)
            if len(desc) < 9:
                break
            pos += 10
            if desc[8] & 0x80:
                pos += 3 * (2 ** ((desc[8] & 7) + 1))
            pos = skip_subblocks(pos + 1)
        else:
            return None, [f"invalid GIF block 0x{b[0]:02x}"]
        if pos is None:
            break
    return None, ["GIF trailer not found"]


def _pdf_end(read: Reader, start: int, limit: int) -> tuple[int | None, list[str]]:
    window = read(start, min(limit - start, 50 * MB))
    nxt = window.find(b"%PDF-", 5)
    if nxt > 0:
        window = window[:nxt]
    idx = window.rfind(b"%%EOF")
    if idx < 0:
        return None, ["PDF %%EOF trailer not found"]
    end = idx + 5
    while end < len(window) and window[end:end + 1] in (b"\r", b"\n"):
        end += 1
    return start + end, []


def _zip_end(read: Reader, start: int, limit: int) -> tuple[int | None, list[str]]:
    window = read(start, min(limit - start, 100 * MB))
    nxt = window.find(b"PK\x03\x04", 4)
    # The next local header belongs to this archive; find the EOCD instead.
    idx = window.find(b"PK\x05\x06")
    if idx < 0 or len(window) < idx + 22:
        return None, ["ZIP end-of-central-directory record not found"]
    comment_len = struct.unpack("<H", window[idx + 20:idx + 22])[0]
    del nxt
    return start + idx + 22 + comment_len, []


def _sqlite_end(read: Reader, start: int, limit: int) -> tuple[int | None, list[str]]:
    hdr = read(start, 100)
    if len(hdr) < 100:
        return None, ["truncated SQLite header"]
    page_size = struct.unpack(">H", hdr[16:18])[0]
    page_size = 65536 if page_size == 1 else page_size
    pages = struct.unpack(">I", hdr[28:32])[0]
    if page_size < 512 or page_size & (page_size - 1) or pages == 0:
        return None, ["SQLite header has no valid in-header page count"]
    end = start + page_size * pages
    if end > limit:
        return None, ["SQLite database extends past the unallocated run"]
    return end, []


CARVERS = [
    # (type, ext, header regex, end finder, max size)
    ("JPEG image", "jpg", re.compile(rb"\xff\xd8\xff[\xdb\xe0-\xef\xfe]"), _jpeg_end, 30 * MB),
    ("PNG image", "png", re.compile(rb"\x89PNG\r\n\x1a\n"), _png_end, 30 * MB),
    ("GIF image", "gif", re.compile(rb"GIF8[79]a"), _gif_end, 20 * MB),
    ("PDF document", "pdf", re.compile(rb"%PDF-1\.[0-7]|%PDF-2\.0"), _pdf_end, 50 * MB),
    ("ZIP archive", "zip", re.compile(rb"PK\x03\x04[\x0a\x14\x2d]\x00"), _zip_end, 100 * MB),
    ("SQLite database", "sqlite", re.compile(rb"SQLite format 3\x00"), _sqlite_end, 200 * MB),
]
_COMBINED = re.compile(b"|".join(b"(" + c[2].pattern + b")" for c in CARVERS))


# ---------------------------------------------------------------- validation
def validate(file_type: str, data: bytes) -> tuple[str, list[str], str | None]:
    """Return (validation, reasons, refined extension)."""
    try:
        if file_type in ("JPEG image", "PNG image", "GIF image"):
            from PIL import Image

            with Image.open(io.BytesIO(data)) as im:
                im.verify()
            with Image.open(io.BytesIO(data)) as im:
                im.load()
            return "VALID", [], None
        if file_type == "ZIP archive":
            import zipfile

            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                bad = zf.testzip()
                names = zf.namelist()
            if bad:
                return "CORRUPT", [f"CRC error in member {bad}"], None
            ext = None
            if "[Content_Types].xml" in names:
                if any(n.startswith("word/") for n in names):
                    ext = "docx"
                elif any(n.startswith("xl/") for n in names):
                    ext = "xlsx"
                elif any(n.startswith("ppt/") for n in names):
                    ext = "pptx"
            return "VALID", [], ext
        if file_type == "PDF document":
            from pypdf import PdfReader

            r = PdfReader(io.BytesIO(data), strict=False)
            _ = len(r.pages)
            return "VALID", [], None
        if file_type == "SQLite database":
            return ("VALID" if data[:16] == b"SQLite format 3\x00" else "CORRUPT"), [], None
    except Exception as exc:
        return "CORRUPT", [f"{type(exc).__name__}: {exc}"[:200]], None
    return "UNKNOWN", [], None


# ---------------------------------------------------------------- driver
def carve_range(read: Reader, start: int, end: int, validate_max: int = 64 * MB,
                window: int = 2 * MB) -> Iterator[CarveResult]:
    """Carve every recognised file whose header lies in [start, end).

    Headers whose structure is invalid immediately after the magic bytes are
    discarded as coincidental byte patterns; headers with a valid start but no
    complete structure are reported as PARTIAL with LOW confidence.
    """
    overlap = 32
    pos = start
    while pos < end:
        buf = read(pos, min(window, end - pos))
        if not buf:
            break
        at_end = pos + len(buf) >= end
        m = _COMBINED.search(buf)
        if m is None or (not at_end and m.start() > len(buf) - overlap):
            pos += len(buf) if at_end else max(1, len(buf) - overlap)
            continue
        hit = pos + m.start()
        ftype, ext, _, finder, max_size = CARVERS[m.lastindex - 1]
        limit = min(end, hit + max_size)
        file_end, reasons = finder(read, hit, limit)
        if file_end is None:
            pos = hit + 1
            if any(r.startswith("invalid") for r in reasons):
                continue  # coincidental signature, not a file
            length = min(limit - hit, 2 * MB)
            yield CarveResult(ftype, ext, hit, length, False, "PARTIAL", "LOW",
                              reasons + ["only a partial file could be recovered"],
                              read(hit, 16).hex())
            continue
        length = file_end - hit
        res = CarveResult(ftype, ext, hit, length, True, header_hex=read(hit, 16).hex())
        res.reasons = list(reasons)
        if length <= validate_max:
            v, vreasons, refined = validate(ftype, read(hit, length))
            res.validation = v
            res.reasons += vreasons
            if refined:
                res.extension = refined
                res.file_type = {"docx": "Word document (OOXML)", "xlsx": "Excel workbook (OOXML)",
                                 "pptx": "PowerPoint (OOXML)"}[refined]
        else:
            res.reasons.append("too large to validate in-process")
        if res.validation == "VALID" and not reasons:
            res.confidence = "HIGH"
        elif res.validation in ("VALID", "UNKNOWN"):
            res.confidence = "MEDIUM"
        yield res
        pos = file_end
