import shutil
import subprocess

import pytest

from dfengine.hashing import hash_files, hash_media
from dfengine.image import UnsupportedFormat, detect_format, open_image
from dfengine.volumes import analyze_volumes


def test_detect_format(mixed_raw, mixed_e01):
    assert detect_format(mixed_raw) == "RAW"
    assert detect_format(mixed_e01) == "E01"


def test_raw_media_hash_matches_ground_truth(mixed_source, manifest):
    progress = []
    h = hash_media(mixed_source, progress=lambda d, t: progress.append((d, t)))
    assert h["sha256"] == manifest["images"]["mixed_mbr"]["sha256"]
    assert progress[-1][0] == progress[-1][1] == manifest["images"]["mixed_mbr"]["size"]


def test_e01_media_hash_equals_raw_and_stored_hashes(mixed_e01, mixed_raw, manifest):
    with open_image(mixed_e01) as src:
        assert src.fmt == "E01"
        assert src.size == manifest["images"]["mixed_mbr"]["size"]
        h = hash_media(src)
        stored = src.metadata["stored_hashes"]
        assert src.metadata.get("case_number") == "FIXTURE-001"
    assert h["sha256"] == manifest["images"]["mixed_mbr"]["sha256"]
    raw_md5 = hash_files([mixed_raw])["md5"]
    assert stored["md5"] == h["md5"] == raw_md5
    assert stored["sha1"] == h["sha1"]


def test_container_hash_differs_from_media_hash_for_e01(mixed_e01, manifest):
    assert hash_files([mixed_e01])["sha256"] != manifest["images"]["mixed_mbr"]["sha256"]


def test_partitions_match_manifest(volumes, manifest):
    vs_type, vols = volumes
    assert vs_type == "DOS/MBR"
    with_fs = [v for v in vols if v.fs_type]
    expected = manifest["images"]["mixed_mbr"]["partitions"]
    assert [(v.start_sector, v.length_sectors, v.fs_type) for v in with_fs] == \
           [(p["start_sector"], p["length_sectors"], p["fs_type"]) for p in expected]
    labels = {v.fs_type: v.fs_label for v in with_fs}
    assert labels["NTFS"] == "FIXNTFS"
    assert labels["FAT32"] == "FIXFAT"
    serials = {v.fs_type: v.fs_serial for v in with_fs}
    assert serials["FAT32"] == "1A2B-3C4D"
    assert serials["NTFS"] == "1234-5678"
    # unpartitioned tail reported as unallocated space
    assert any(not v.allocated and v.start_sector * 512 >= 65 * 1024 * 1024 for v in vols)


@pytest.mark.skipif(not shutil.which("mmls"), reason="sleuthkit CLI not installed")
def test_partitions_cross_validated_with_mmls(mixed_raw, volumes):
    out = subprocess.run(["mmls", str(mixed_raw)], capture_output=True, text=True, check=True).stdout
    starts = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[0].rstrip(":").isdigit() and parts[2].isdigit():
            starts.add(int(parts[2]))
    assert {v.start_sector for v in volumes[1]} <= starts


def test_gpt_exfat(gpt_raw, manifest):
    with open_image(gpt_raw) as src:
        vs_type, vols = analyze_volumes(src)
    assert vs_type == "GPT"
    data = [v for v in vols if v.fs_type]
    assert len(data) == 1
    assert data[0].fs_type == "EXFAT"
    assert data[0].start_sector == manifest["images"]["gpt_exfat"]["partition_start_sector"]


def test_aff4_reported_unsupported(tmp_path):
    p = tmp_path / "x.aff4"
    p.write_bytes(b"PK\x03\x04" + b"\x00" * 100)
    with pytest.raises(UnsupportedFormat, match="AFF4"):
        open_image(p)


def test_no_partition_table_is_reported(tmp_path):
    p = tmp_path / "blank.raw"
    p.write_bytes(b"\x00" * 1024 * 1024)
    with open_image(p) as src:
        vs, vols = analyze_volumes(src)
    assert vs is None and vols[0].analysis_status == "UNSUPPORTED"
