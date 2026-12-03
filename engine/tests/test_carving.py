import hashlib

from dfengine.carving import carve_range
from dfengine.fs.unalloc import unallocated_ranges


def _sha(source, off, length):
    return hashlib.sha256(source.read(off, length)).hexdigest()


def _carve_all(source, ranges):
    out = []
    for s, e in ranges:
        out.extend(carve_range(source.read, s, e))
    return out


def test_ntfs_unallocated_contains_planted_jpeg(mixed_source, ntfs, manifest):
    exp = manifest["images"]["mixed_mbr"]["files"]["ntfs"]["carve:jpeg"]
    method, ranges = unallocated_ranges(ntfs)
    assert method == "ntfs-$Bitmap"
    assert any(s <= exp["offset"] < e for s, e in ranges)
    hits = _carve_all(mixed_source, ranges)
    jpeg = [h for h in hits if h.image_offset == exp["offset"]]
    assert jpeg, f"no carve at {exp['offset']}: {[(h.file_type, h.image_offset) for h in hits]}"
    h = jpeg[0]
    assert h.complete and h.validation == "VALID" and h.confidence == "HIGH"
    assert h.length == exp["length"]
    assert _sha(mixed_source, h.image_offset, h.length) == exp["sha256"]


def test_fat_unallocated_png_from_fat_table(mixed_source, fat, manifest):
    exp = manifest["images"]["mixed_mbr"]["files"]["fat"]["carve:png"]
    method, ranges = unallocated_ranges(fat)
    assert method == "fat-table"
    hits = [h for h in _carve_all(mixed_source, ranges) if h.image_offset == exp["offset"]]
    assert hits and hits[0].file_type == "PNG image" and hits[0].length == exp["length"]
    assert _sha(mixed_source, exp["offset"], hits[0].length) == exp["sha256"]


def test_unpartitioned_space_jpeg_and_truncated_png(mixed_source, volumes, manifest):
    gap = manifest["images"]["mixed_mbr"]["gap_carve"]
    tail = [v for v in volumes[1] if not v.allocated and v.offset >= 65 * 1024 * 1024][0]
    hits = list(carve_range(mixed_source.read, tail.offset, tail.offset + tail.length_sectors * 512))
    jpg = next(h for h in hits if h.image_offset == gap["jpeg"]["offset"])
    assert jpg.confidence == "HIGH" and jpg.length == gap["jpeg"]["length"]
    png = next(h for h in hits if h.image_offset == gap["truncated_png_offset"])
    assert not png.complete and png.validation == "PARTIAL" and png.confidence == "LOW"


def test_random_noise_does_not_produce_complete_files():
    import random

    rnd = random.Random(0)
    blob = bytes(rnd.getrandbits(8) for _ in range(2 * 1024 * 1024))
    hits = list(carve_range(lambda o, n: blob[o:o + n], 0, len(blob)))
    assert not [h for h in hits if h.complete and h.validation == "VALID"]
