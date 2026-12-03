"""Build small disk images with known ground truth for the engine test-suite.

Usage (from repo root):
  docker run --rm --device /dev/fuse --cap-add SYS_ADMIN --security-opt apparmor:unconfined \
    -v "$PWD":/work dfir-imgbuilder tools/imgbuilder/build_fixtures.py engine/tests/fixtures

Outputs (committed, gzip-compressed): mixed_mbr.raw.gz, mixed_mbr.E01, gpt_exfat.raw.gz,
and manifest.json holding every expected value the tests assert on.
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import imgkit as K  # noqa: E402
import samples as S  # noqa: E402

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
tmp = Path(tempfile.mkdtemp())
T0 = K.dt("2025-06-01T09:00:00")
manifest = {"images": {}}

# --------------------------------------------------------------------- mixed MBR
FAT_START, FAT_SIZE = 1 * K.MiB, 40 * K.MiB
NTFS_START, NTFS_SIZE = 41 * K.MiB, 16 * K.MiB
EXT_START, EXT_SIZE = 57 * K.MiB, 8 * K.MiB
DISK_SIZE = 68 * K.MiB  # 65..68 MiB left unpartitioned
GAP_JPEG_OFFSET = 66 * K.MiB + 4096

files = {}

# FAT32
fat = K.FATVolume(tmp / "fat.img", FAT_SIZE, "FIXFAT", 0x1A2B3C4D, fat=32, cluster_sectors=1)
fat.mkdir("/docs", T0)
f_note = b"FAT32 note file\r\n" * 20
fat.write("/docs/note.txt", f_note, T0)
f_photo = S.jpeg(seed=11, text="fat photo")
fat.write("/docs/photo.jpg", f_photo, T0)
f_del = S.pdf("Deleted FAT doc", "Fixture", ["this file is deleted from FAT"], T0, T0)
fat.write("/docs/gone.pdf", f_del, T0)
fat.delete("/docs/gone.pdf", T0)
f_png = S.png(seed=5)
fat_png_fs_off = fat.last_clusters_offset(len(f_png))
K.write_at(fat.img, fat_png_fs_off, f_png)
files["fat"] = {
    "/docs/note.txt": K.sha256(f_note), "/docs/photo.jpg": K.sha256(f_photo),
    "deleted:/docs/gone.pdf": K.sha256(f_del),
    "carve:png": {"offset": FAT_START + fat_png_fs_off, "length": len(f_png), "sha256": K.sha256(f_png)},
}

# NTFS
ntfs = K.NTFSVolume(tmp / "ntfs.img", NTFS_SIZE, "FIXNTFS", serial=0x00C0FFEE12345678)
n_report = b"Quarterly report\r\n" * 50
n_secret = b"hidden alternate data stream payload\n"
n_del = S.pdf("Deleted NTFS doc", "Fixture", ["deleted from NTFS"], T0, T0) + b"%" + b"x" * 20000
n_hidden = b"hidden file\n"
n_jpeg = S.jpeg(seed=21, width=400, height=300, text="carve me")
with ntfs.mounted(T0):
    ntfs.mkdir("/Users/alice/Documents")
    ntfs.write("/Users/alice/Documents/report.txt", n_report)
    ntfs.write_ads("/Users/alice/Documents/report.txt", "secret", n_secret)
    ntfs.write("/Users/alice/Documents/hidden.txt", n_hidden)
    ntfs.set_attrib("/Users/alice/Documents/hidden.txt", 0x2 | 0x20)
    ntfs.write("/Users/alice/Documents/removed.pdf", n_del, K.dt("2025-06-01T10:00:00"))
    ntfs.delete("/Users/alice/Documents/removed.pdf", K.dt("2025-06-01T11:00:00"))
    ntfs.write("/Users/alice/Documents/stomped.exe", b"MZ" + b"\x00" * 510, K.dt("2025-06-01T12:00:00"))
    ntfs.set_si_times("/Users/alice/Documents/stomped.exe", K.dt("2019-01-01T00:00:00"),
                      K.dt("2019-01-01T00:00:00"), K.dt("2019-01-01T00:00:00"), K.dt("2019-01-01T00:00:00"))
free = ntfs.cluster_runs_free(min_clusters=len(n_jpeg) // 4096 + 4)
cl = free[-1][1] - (len(n_jpeg) // 4096 + 3)
K.write_at(ntfs.img, cl * 4096, n_jpeg)
files["ntfs"] = {
    "/Users/alice/Documents/report.txt": K.sha256(n_report),
    "ads:/Users/alice/Documents/report.txt:secret": K.sha256(n_secret),
    "hidden:/Users/alice/Documents/hidden.txt": K.sha256(n_hidden),
    "deleted:/Users/alice/Documents/removed.pdf": K.sha256(n_del),
    "stomped:/Users/alice/Documents/stomped.exe": {"si_created": "2019-01-01T00:00:00+00:00", "fn_created": "2025-06-01T12:00:00+00:00"},
    "carve:jpeg": {"offset": NTFS_START + cl * 4096, "length": len(n_jpeg), "sha256": K.sha256(n_jpeg)},
    "volume_serial": "00C0FFEE12345678",
}

# ext4 (populated from a directory; deletion via debugfs — no mount required)
src = tmp / "extsrc"
(src / "etc").mkdir(parents=True)
e_conf = b"setting=1\n" * 10
(src / "etc" / "app.conf").write_bytes(e_conf)
(src / "etc" / "doomed.log").write_bytes(b"log line\n" * 500)
K.run(["mke2fs", "-q", "-t", "ext4", "-L", "FIXEXT", "-b", "1024", "-d", str(src), str(tmp / "ext.img"), str(EXT_SIZE // 1024)])
K.run(["debugfs", "-w", "-R", "rm /etc/doomed.log", str(tmp / "ext.img")])
files["ext4"] = {"/etc/app.conf": K.sha256(e_conf), "deleted:/etc/doomed.log": None}

disk = tmp / "mixed_mbr.raw"
K.make_disk(disk, DISK_SIZE, "dos", [
    {"start": FAT_START, "size": FAT_SIZE, "type": "c"},
    {"start": NTFS_START, "size": NTFS_SIZE, "type": "7"},
    {"start": EXT_START, "size": EXT_SIZE, "type": "83"},
])
K.place(disk, fat.img, FAT_START)
K.place(disk, ntfs.img, NTFS_START)
K.place(disk, tmp / "ext.img", EXT_START)
gap_jpeg = S.jpeg(seed=31, text="unpartitioned")
K.write_at(disk, GAP_JPEG_OFFSET, gap_jpeg)
truncated_png = S.png(seed=7, width=300, height=300)
K.write_at(disk, GAP_JPEG_OFFSET + 512 * 1024, truncated_png[: len(truncated_png) // 2])

manifest["images"]["mixed_mbr"] = {
    "size": DISK_SIZE, "sha256": K.sha256_file(disk),
    "partitions": [
        {"start_sector": FAT_START // 512, "length_sectors": FAT_SIZE // 512, "fs_type": "FAT32", "label": "FIXFAT"},
        {"start_sector": NTFS_START // 512, "length_sectors": NTFS_SIZE // 512, "fs_type": "NTFS", "label": "FIXNTFS"},
        {"start_sector": EXT_START // 512, "length_sectors": EXT_SIZE // 512, "fs_type": "EXT4"},
    ],
    "files": files,
    "gap_carve": {"jpeg": {"offset": GAP_JPEG_OFFSET, "length": len(gap_jpeg), "sha256": K.sha256(gap_jpeg)},
                  "truncated_png_offset": GAP_JPEG_OFFSET + 512 * 1024},
}
K.gzip_file(disk, out / "mixed_mbr.raw.gz")
segs = K.to_e01(disk, out / "mixed_mbr", {"case_number": "FIXTURE-001", "evidence_number": "E1",
                                         "examiner": "fixture-builder", "description": "engine test fixture"})
manifest["images"]["mixed_mbr"]["e01_segments"] = [s.name for s in segs]

# --------------------------------------------------------------------- GPT + exFAT
ex = tmp / "exfat.img"
with open(ex, "wb") as fh:
    fh.truncate(8 * K.MiB)
K.run(["mkfs.exfat", "-L", "FIXEXFAT", str(ex)])
gdisk = tmp / "gpt_exfat.raw"
K.make_disk(gdisk, 12 * K.MiB, "gpt", [{"start": 1 * K.MiB, "size": 8 * K.MiB,
                                        "type": "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", "name": "Data"}])
K.place(gdisk, ex, 1 * K.MiB)
K.gzip_file(gdisk, out / "gpt_exfat.raw.gz")
manifest["images"]["gpt_exfat"] = {"sha256": K.sha256_file(gdisk), "partition_start_sector": 2048, "fs_type": "EXFAT"}

K.write_manifest(out / "manifest.json", manifest)
K.chown_to_host(out)
print("fixtures written to", out)
