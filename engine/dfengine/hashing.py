"""Streaming cryptographic hashing with real progress reporting."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable

ProgressCb = Callable[[int, int], None]

CHUNK = 4 * 1024 * 1024


def _new():
    return {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}


def hash_bytes(data: bytes) -> dict[str, str]:
    hs = _new()
    for h in hs.values():
        h.update(data)
    return {k: h.hexdigest() for k, h in hs.items()}


def hash_files(paths: Iterable[str], progress: ProgressCb | None = None) -> dict[str, str]:
    """Hash the concatenation of files (e.g. the container bytes of a segment set)."""
    import os

    paths = list(paths)
    total = sum(os.path.getsize(p) for p in paths)
    done = 0
    hs = _new()
    for p in paths:
        with open(p, "rb") as fh:
            while chunk := fh.read(CHUNK):
                for h in hs.values():
                    h.update(chunk)
                done += len(chunk)
                if progress:
                    progress(done, total)
    return {k: h.hexdigest() for k, h in hs.items()}


def hash_media(source, progress: ProgressCb | None = None) -> dict[str, str]:
    """Hash the decoded media stream of an opened ImageSource (what the disk contained)."""
    hs = _new()
    total = source.size
    done = 0
    for _, chunk in source.iter_chunks(CHUNK):
        for h in hs.values():
            h.update(chunk)
        done += len(chunk)
        if progress:
            progress(done, total)
    if done != total:
        raise IOError(f"short read while hashing media: {done} of {total} bytes")
    return {k: h.hexdigest() for k, h in hs.items()}


def hash_stream(read_iter: Iterable[bytes]) -> dict[str, str]:
    hs = _new()
    for chunk in read_iter:
        for h in hs.values():
            h.update(chunk)
    return {k: h.hexdigest() for k, h in hs.items()}
