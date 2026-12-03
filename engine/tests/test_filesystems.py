import shutil
import subprocess

import pytest

from dfengine.hashing import hash_stream


def _by_path(fsw):
    return {e.path: e for e in fsw.walk()}


@pytest.fixture(scope="module")
def ntfs_entries(ntfs):
    return _by_path(ntfs)


@pytest.fixture(scope="module")
def fat_entries(fat):
    return _by_path(fat)


@pytest.fixture(scope="module")
def ext_entries(ext4):
    return _by_path(ext4)


def _content_sha(fsw, e, stream=None):
    return hash_stream(fsw.iter_content(e.meta_addr, stream=stream))["sha256"]


def test_ntfs_allocated_file_content(ntfs, ntfs_entries, manifest):
    exp = manifest["images"]["mixed_mbr"]["files"]["ntfs"]
    e = ntfs_entries["/Users/alice/Documents/report.txt"]
    assert not e.deleted and e.entry_type == "FILE"
    assert _content_sha(ntfs, e) == exp["/Users/alice/Documents/report.txt"]


def test_ntfs_alternate_data_stream(ntfs, ntfs_entries, manifest):
    exp = manifest["images"]["mixed_mbr"]["files"]["ntfs"]
    e = ntfs_entries["/Users/alice/Documents/report.txt"]
    assert [s.name for s in e.streams] == ["secret"]
    assert _content_sha(ntfs, e, "secret") == exp["ads:/Users/alice/Documents/report.txt:secret"]


def test_ntfs_hidden_attribute(ntfs_entries):
    assert ntfs_entries["/Users/alice/Documents/hidden.txt"].hidden
    assert not ntfs_entries["/Users/alice/Documents/report.txt"].hidden


def test_ntfs_deleted_file_recovered_intact(ntfs, ntfs_entries, manifest):
    exp = manifest["images"]["mixed_mbr"]["files"]["ntfs"]
    e = ntfs_entries["/Users/alice/Documents/removed.pdf"]
    assert e.deleted
    assert _content_sha(ntfs, e) == exp["deleted:/Users/alice/Documents/removed.pdf"]


def test_ntfs_si_vs_fn_timestomp_visible(ntfs_entries, manifest):
    exp = manifest["images"]["mixed_mbr"]["files"]["ntfs"]["stomped:/Users/alice/Documents/stomped.exe"]
    e = ntfs_entries["/Users/alice/Documents/stomped.exe"]
    assert e.times["created"].isoformat() == exp["si_created"]
    from datetime import datetime

    assert abs((e.fn_times["created"] - datetime.fromisoformat(exp["fn_created"])).total_seconds()) < 1


def test_fat_files_and_deleted(fat, fat_entries, manifest):
    exp = manifest["images"]["mixed_mbr"]["files"]["fat"]
    assert _content_sha(fat, fat_entries["/docs/note.txt"]) == exp["/docs/note.txt"]
    assert _content_sha(fat, fat_entries["/docs/photo.jpg"]) == exp["/docs/photo.jpg"]
    deleted = [e for p, e in fat_entries.items() if e.deleted and p.lower().endswith(".pdf")]
    assert len(deleted) == 1, "FAT deleted entry should be listed (first char replaced)"
    # FAT recovery relies on contiguous allocation; on a fresh volume this holds.
    assert _content_sha(fat, deleted[0]) == exp["deleted:/docs/gone.pdf"]
    assert deleted[0].local_time_fs


def test_ext4_files_and_metadata_only_deletion(ext4, ext_entries, manifest):
    exp = manifest["images"]["mixed_mbr"]["files"]["ext4"]
    assert _content_sha(ext4, ext_entries["/etc/app.conf"]) == exp["/etc/app.conf"]
    deleted = ext_entries.get("/etc/doomed.log")
    assert deleted is not None and deleted.deleted
    # Note: the Linux kernel zeroes the extent tree on unlink, so on real ext4 evidence
    # only the name/inode survive. This fixture was deleted with debugfs, which leaves
    # extents intact, so the engine legitimately still sees runs here. The recovery
    # layer applies DELETED_CONTENT_SUPPORT["EXT4"] == "metadata" to grade confidence.
    from dfengine.volumes import DELETED_CONTENT_SUPPORT

    assert DELETED_CONTENT_SUPPORT["EXT4"] == "metadata"


@pytest.mark.skipif(not shutil.which("fls"), reason="sleuthkit CLI not installed")
def test_ntfs_entry_names_match_fls(mixed_raw, ntfs, ntfs_entries):
    out = subprocess.run(["fls", "-r", "-p", "-o", str(ntfs.offset // 512), str(mixed_raw)],
                         capture_output=True, text=True, check=True).stdout
    fls_paths = {"/" + line.split("\t", 1)[1] for line in out.splitlines() if "\t" in line}
    fls_paths = {p.split(":", 1)[0] if ":" in p.rsplit("/", 1)[-1] else p for p in fls_paths}
    ours = {p for p in ntfs_entries if p != "/"}
    assert fls_paths <= ours | {p.rstrip(" (deleted)") for p in fls_paths}
    assert "/Users/alice/Documents/removed.pdf" in ours


def test_read_range_bounds(ntfs, ntfs_entries):
    e = ntfs_entries["/Users/alice/Documents/report.txt"]
    assert ntfs.read_range(e.meta_addr, 0, 16) == b"Quarterly report"
    assert ntfs.read_range(e.meta_addr, e.size + 10, 16) == b""
