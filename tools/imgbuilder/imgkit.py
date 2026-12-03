"""Helpers for building synthetic, deterministic forensic disk images.

Runs inside the dfir-imgbuilder container (root, /dev/fuse available).
Clock control: every write goes through libfaketime, so the file-system
timestamps written by ntfs-3g / mtools reflect the scenario's timeline rather
than the build machine's clock.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

FAKETIME_LIB = "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"
MiB = 1024 * 1024


def run(cmd, env=None, input=None, check=True):
    e = os.environ.copy()
    e["MTOOLS_SKIP_CHECK"] = "1"
    if env:
        e.update(env)
    res = subprocess.run(cmd, env=e, input=input, capture_output=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"{cmd} failed ({res.returncode}): {res.stderr.decode(errors='replace')}")
    return res.stdout


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dt(s: str) -> datetime:
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)


def filetime(d: datetime) -> int:
    return int((d - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)


def faketime_env(at: datetime) -> dict:
    return {"LD_PRELOAD": FAKETIME_LIB, "FAKETIME": "@" + at.strftime("%Y-%m-%d %H:%M:%S"), "TZ": "UTC"}


# ------------------------------------------------------------------ disk layout
def make_disk(path: Path, size: int, label: str, parts: list[dict]) -> list[dict]:
    """parts: [{"start": bytes, "size": bytes, "type": sfdisk type, "name": str}]"""
    with open(path, "wb") as fh:
        fh.truncate(size)
    lines = [f"label: {label}", "unit: sectors", ""]
    for p in parts:
        line = f"start={p['start'] // 512}, size={p['size'] // 512}, type={p['type']}"
        if label == "gpt" and p.get("name"):
            line += f', name="{p["name"]}"'
        lines.append(line)
    run(["sfdisk", "--no-reread", "--no-tell-kernel", str(path)], input="\n".join(lines).encode())
    return parts


def place(disk: Path, fs_img: Path, offset: int):
    with open(fs_img, "rb") as src, open(disk, "r+b") as dst:
        dst.seek(offset)
        shutil.copyfileobj(src, dst, 1 << 20)


def write_at(img: Path, offset: int, data: bytes):
    with open(img, "r+b") as fh:
        fh.seek(offset)
        fh.write(data)


# ------------------------------------------------------------------ NTFS
class NTFSVolume:
    """Mount an NTFS image file through ntfs-3g with a controllable clock."""

    def __init__(self, img: Path, size: int, label: str, serial: int | None = None):
        self.img = Path(img)
        with open(self.img, "wb") as fh:
            fh.truncate(size)
        run(["mkntfs", "-q", "-F", "-f", "-L", label, "-c", "4096", str(self.img)])
        if serial is not None:
            # Volume serial number lives at offset 0x48 of the boot sector (and its backup).
            sector = 512
            write_at(self.img, 0x48, struct.pack("<Q", serial))
            write_at(self.img, size - sector + 0x48, struct.pack("<Q", serial))
        self.mnt = Path(tempfile.mkdtemp(prefix="ntfs"))
        self.clock_file = Path(tempfile.mktemp(prefix="ft"))

    def set_clock(self, at: datetime):
        self.clock_file.write_text("@" + at.strftime("%Y-%m-%d %H:%M:%S"))
        time.sleep(0.05)

    @contextlib.contextmanager
    def mounted(self, start: datetime):
        self.set_clock(start)
        env = {"LD_PRELOAD": FAKETIME_LIB, "FAKETIME_TIMESTAMP_FILE": str(self.clock_file),
               "FAKETIME_NO_CACHE": "1", "TZ": "UTC"}
        run(["ntfs-3g", str(self.img), str(self.mnt), "-o", "streams_interface=windows,no_def_opts"], env=env)
        try:
            yield self
        finally:
            os.sync()
            run(["umount", str(self.mnt)])
            self.apply_timestomps()

    def p(self, rel: str) -> Path:
        return self.mnt / rel.lstrip("/")

    def mkdir(self, rel: str):
        self.p(rel).mkdir(parents=True, exist_ok=True)

    def write(self, rel: str, data: bytes, at: datetime | None = None):
        if at:
            self.set_clock(at)
        path = self.p(rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def write_ads(self, rel: str, stream: str, data: bytes):
        with open(f"{self.p(rel)}:{stream}", "wb") as fh:
            fh.write(data)

    def set_attrib(self, rel: str, attrs: int):
        os.setxattr(self.p(rel), "system.ntfs_attrib", struct.pack("<I", attrs))

    def set_si_times(self, rel: str, created: datetime, modified: datetime, accessed: datetime, changed: datetime):
        """Queue a $STANDARD_INFORMATION-only rewrite (what SetFileTime-based timestomping
        tools do). ntfs-3g's own time xattr also rewrites $FILE_NAME, so the record is
        patched directly after unmount — see apply_timestomps()."""
        st = os.stat(self.p(rel))
        self._stomps = getattr(self, "_stomps", [])
        self._stomps.append((st.st_ino, Path(rel).name, (created, modified, changed, accessed)))

    def apply_timestomps(self):
        with open(self.img, "rb") as fh:
            boot = fh.read(512)
        bps = struct.unpack_from("<H", boot, 0x0B)[0]
        spc = boot[0x0D]
        mft_cluster = struct.unpack_from("<Q", boot, 0x30)[0]
        mft_off = mft_cluster * bps * spc
        for ino, name, (c, m, mc, a) in getattr(self, "_stomps", []):
            rec_off = mft_off + ino * 1024
            with open(self.img, "r+b") as fh:
                fh.seek(rec_off)
                rec = bytearray(fh.read(1024))
                if rec[:4] != b"FILE" or name.encode("utf-16-le") not in rec:
                    raise RuntimeError(f"MFT record {ino} at {rec_off} is not {name}; MFT not contiguous?")
                off = struct.unpack_from("<H", rec, 0x14)[0]
                while off < 1024:
                    atype, alen = struct.unpack_from("<II", rec, off)
                    if atype == 0xFFFFFFFF or alen == 0:
                        raise RuntimeError("no $STANDARD_INFORMATION found")
                    if atype == 0x10:
                        content = off + struct.unpack_from("<H", rec, off + 0x14)[0]
                        struct.pack_into("<4Q", rec, content, filetime(c), filetime(m), filetime(mc), filetime(a))
                        assert content + 32 < 510, "SI times overlap the update-sequence fixup"
                        break
                    off += alen
                fh.seek(rec_off)
                fh.write(rec)
        self._stomps = []

    def delete(self, rel: str, at: datetime | None = None):
        if at:
            self.set_clock(at)
        p = self.p(rel)
        if p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()

    def bitmap(self) -> bytes:
        return run(["ntfscat", "-i", "6", str(self.img)])

    def cluster_runs_free(self, min_clusters: int) -> list[tuple[int, int]]:
        bm = self.bitmap()
        nbits = os.path.getsize(self.img) // 4096
        free, start = [], None
        for i in range(nbits):
            used = bm[i >> 3] & (1 << (i & 7)) if (i >> 3) < len(bm) else 0
            if not used and start is None:
                start = i
            elif used and start is not None:
                if i - start >= min_clusters:
                    free.append((start, i))
                start = None
        if start is not None and nbits - start >= min_clusters:
            free.append((start, nbits))
        return free


# ------------------------------------------------------------------ FAT
class FATVolume:
    def __init__(self, img: Path, size: int, label: str, serial: int, fat: int = 32, cluster_sectors: int = 1):
        self.img = Path(img)
        with open(self.img, "wb") as fh:
            fh.truncate(size)
        run(["mkfs.fat", "-F", str(fat), "-s", str(cluster_sectors), "-n", label, "-i", f"{serial:08X}", str(self.img)])
        self.src = Path(tempfile.mkdtemp(prefix="fatsrc"))

    def mkdir(self, rel: str, at: datetime):
        run(["mmd", "-i", str(self.img), "::" + rel], env=faketime_env(at))

    def write(self, rel: str, data: bytes, at: datetime):
        tmp = self.src / "x"
        tmp.write_bytes(data)
        ts = at.timestamp()
        os.utime(tmp, (ts, ts))
        run(["mcopy", "-m", "-o", "-i", str(self.img), str(tmp), "::" + rel], env=faketime_env(at))

    def delete(self, rel: str, at: datetime):
        run(["mdel", "-i", str(self.img), "::" + rel], env=faketime_env(at))

    def geometry(self) -> dict:
        with open(self.img, "rb") as fh:
            b = fh.read(512)
        bps, spc, reserved, nfats = struct.unpack_from("<HBHB", b, 11)
        root_entries = struct.unpack_from("<H", b, 17)[0]
        total = struct.unpack_from("<H", b, 19)[0] or struct.unpack_from("<I", b, 32)[0]
        fatsz = struct.unpack_from("<H", b, 22)[0] or struct.unpack_from("<I", b, 36)[0]
        first_data = reserved + nfats * fatsz + ((root_entries * 32) + bps - 1) // bps
        return {"bps": bps, "spc": spc, "first_data_sector": first_data,
                "clusters": (total - first_data) // spc, "cluster_bytes": bps * spc}

    def last_clusters_offset(self, nbytes: int) -> int:
        """Byte offset (within the FS) of a region in the final clusters, which a
        freshly built, lightly used FAT volume leaves unallocated."""
        g = self.geometry()
        need = -(-nbytes // g["cluster_bytes"]) + 2
        cluster = g["clusters"] + 2 - need
        return (g["first_data_sector"] + (cluster - 2) * g["spc"]) * g["bps"]


# ------------------------------------------------------------------ packaging
def to_e01(raw: Path, target_base: Path, meta: dict) -> list[Path]:
    """Create an EnCase-6 E01 with ewfacquire (stores MD5+SHA1 of the media)."""
    cmd = ["ewfacquire", "-u", "-q", "-t", str(target_base), "-f", "encase6", "-c", "best",
           "-d", "sha1", "-b", "64", "-g", "64",
           "-C", meta.get("case_number", ""), "-D", meta.get("description", ""),
           "-e", meta.get("examiner", ""), "-E", meta.get("evidence_number", ""),
           "-N", meta.get("notes", ""), "-m", meta.get("media_type", "fixed"), "-M", "physical",
           str(raw)]
    run(cmd, env={"TZ": "UTC"})
    return sorted(target_base.parent.glob(target_base.name + ".E??"))


def write_manifest(path: Path, data: dict):
    path.write_text(json.dumps(data, indent=2, sort_keys=True, default=str) + "\n")


def gzip_file(src: Path, dst: Path):
    """Deterministic gzip (mtime=0, no embedded name) so rebuilds compare byte-for-byte."""
    import gzip

    with open(src, "rb") as fh, open(dst, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw,
                                                                       compresslevel=9, mtime=0) as gz:
        shutil.copyfileobj(fh, gz, 1 << 20)


def chown_to_host(path: Path):
    uid, gid = os.environ.get("HOST_UID"), os.environ.get("HOST_GID")
    if uid and gid:
        for p in [path, *Path(path).rglob("*")]:
            os.chown(p, int(uid), int(gid))
