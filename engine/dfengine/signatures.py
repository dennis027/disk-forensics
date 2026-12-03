"""File signature identification and extension-vs-content validation."""

from __future__ import annotations

from dataclasses import dataclass

# (label, magic bytes, offset, canonical extensions)
SIGNATURES: list[tuple[str, bytes, int, tuple[str, ...]]] = [
    ("JPEG image", b"\xff\xd8\xff", 0, ("jpg", "jpeg", "jfif")),
    ("PNG image", b"\x89PNG\r\n\x1a\n", 0, ("png",)),
    ("GIF image", b"GIF87a", 0, ("gif",)),
    ("GIF image", b"GIF89a", 0, ("gif",)),
    ("BMP image", b"BM", 0, ("bmp",)),
    ("PDF document", b"%PDF-", 0, ("pdf",)),
    ("ZIP archive", b"PK\x03\x04", 0, ("zip", "docx", "xlsx", "pptx", "jar", "apk", "odt", "ods", "odp", "epub")),
    ("ZIP archive (empty)", b"PK\x05\x06", 0, ("zip",)),
    ("7-Zip archive", b"7z\xbc\xaf\x27\x1c", 0, ("7z",)),
    ("RAR archive", b"Rar!\x1a\x07", 0, ("rar",)),
    ("GZIP archive", b"\x1f\x8b\x08", 0, ("gz", "tgz")),
    ("OLE2 compound document", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, ("doc", "xls", "ppt", "msg", "msi", "db")),
    ("SQLite database", b"SQLite format 3\x00", 0, ("sqlite", "db", "sqlite3")),
    ("Windows PE executable", b"MZ", 0, ("exe", "dll", "sys", "scr", "cpl", "ocx", "com", "drv", "efi", "mui")),
    ("ELF executable", b"\x7fELF", 0, ("so", "elf", "bin", "")),
    ("Windows registry hive", b"regf", 0, ("dat", "hve", "")),
    ("Windows event log (EVTX)", b"ElfFile\x00", 0, ("evtx",)),
    ("Windows prefetch (MAM compressed)", b"MAM\x04", 0, ("pf",)),
    ("Windows prefetch", b"SCCA", 4, ("pf",)),
    ("Windows shortcut (LNK)", b"\x4c\x00\x00\x00\x01\x14\x02\x00", 0, ("lnk",)),
    ("MP4/QuickTime video", b"ftyp", 4, ("mp4", "m4v", "mov", "m4a", "3gp", "heic")),
    ("RIFF container", b"RIFF", 0, ("avi", "wav", "webp")),
    ("MP3 audio", b"ID3", 0, ("mp3",)),
    ("Outlook PST", b"!BDN", 0, ("pst", "ost")),
    ("RTF document", b"{\\rtf", 0, ("rtf",)),
    ("Windows recycle-bin $I record", b"\x02\x00\x00\x00\x00\x00\x00\x00", 0, ()),
]

EXECUTABLE_EXTS = {"exe", "dll", "sys", "scr", "cpl", "ocx", "com", "drv", "efi", "msi"}
SCRIPT_EXTS = {"ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "bat", "cmd", "lnk", "py", "sh"}
# Extensions that make a file look harmless — a PE carrying one is a classic masquerade.
BENIGN_LOOKING_EXTS = {"txt", "pdf", "jpg", "jpeg", "png", "gif", "doc", "docx", "xls", "xlsx", "mp3", "mp4", "csv"}


@dataclass
class SignatureResult:
    label: str | None
    expected_exts: tuple[str, ...]
    extension: str
    mismatch: bool
    note: str = ""


def identify(head: bytes) -> tuple[str | None, tuple[str, ...]]:
    for label, magic, off, exts in SIGNATURES:
        if head[off:off + len(magic)] == magic:
            if label == "Windows PE executable" and not _looks_like_pe(head):
                continue
            if label == "Windows recycle-bin $I record":
                continue  # too generic to identify by bytes alone
            if label == "BMP image" and len(head) >= 14 and head[6:10] != b"\x00\x00\x00\x00":
                continue
            return label, exts
    return None, ()


def _looks_like_pe(head: bytes) -> bool:
    if len(head) < 0x40:
        return True  # can't confirm; MZ alone
    e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
    if e_lfanew + 4 <= len(head):
        return head[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"
    return True


def extension_of(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    if "." not in base.lstrip("."):
        return ""
    return base.rsplit(".", 1)[-1].lower()


def check(name: str, head: bytes) -> SignatureResult:
    ext = extension_of(name)
    label, exts = identify(head)
    if label is None:
        return SignatureResult(None, (), ext, False, "no known signature")
    if not exts or ext in exts:
        return SignatureResult(label, exts, ext, False)
    if ext == "" and label not in ("Windows PE executable",):
        return SignatureResult(label, exts, ext, False, "no extension")
    note = f"content is {label} but extension is '.{ext}'" if ext else f"content is {label} but file has no extension"
    if label == "Windows PE executable" and ext in BENIGN_LOOKING_EXTS:
        note += " (executable disguised as a benign file type)"
    return SignatureResult(label, exts, ext, True, note)
