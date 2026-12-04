"""Raw byte-level search across an image: keyword (ASCII / UTF-16LE), regex and hex.

Searching the raw media (not just parsed files) finds hits in slack,
unallocated space and unpartitioned areas that file-level search misses.
"""

from __future__ import annotations

import re

WINDOW = 8 * 1024 * 1024


def compile_query(query: str, mode: str, encodings=("ascii", "utf-16le"), case_sensitive=False) -> list[tuple[str, re.Pattern]]:
    flags = 0 if case_sensitive else re.IGNORECASE
    if mode == "HEX":
        raw = bytes.fromhex(query.replace(" ", ""))
        if not raw:
            raise ValueError("empty hex pattern")
        return [("hex", re.compile(re.escape(raw)))]
    pats = []
    for enc in encodings:
        if mode == "REGEX":
            if enc != "ascii":
                continue  # byte-regex over UTF-16 is not meaningful; documented limitation
            pats.append(("ascii", re.compile(query.encode("utf-8"), flags)))
        else:
            needle = query.encode("utf-16-le" if enc == "utf-16le" else "utf-8")
            pats.append((enc, re.compile(re.escape(needle), flags)))
    if not pats:
        raise ValueError("no encodings selected")
    return pats


def search(read, size: int, patterns, max_hits: int = 5000, progress=None, max_match: int = 1024):
    """Yield (offset, length, encoding) for every match in [0, size)."""
    overlap = max_match
    pos = 0
    hits = 0
    seen: set[tuple[int, str]] = set()
    while pos < size:
        buf = read(pos, min(WINDOW + overlap, size - pos))
        if not buf:
            break
        for enc, rx in patterns:
            for m in rx.finditer(buf):
                off = pos + m.start()
                if (off, enc) in seen:
                    continue
                if m.start() >= WINDOW and pos + len(buf) < size:
                    continue  # will be found in the next window
                seen.add((off, enc))
                yield off, m.end() - m.start(), enc
                hits += 1
                if hits >= max_hits:
                    return
        pos += WINDOW
        if len(seen) > 100000:
            seen.clear()
        if progress:
            progress(min(pos, size), size)


def preview(read, offset: int, length: int, ctx: int = 48) -> str:
    start = max(0, offset - ctx)
    data = read(start, length + 2 * ctx)
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)
