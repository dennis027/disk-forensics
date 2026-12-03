import gzip
import json
import shutil
from pathlib import Path

import pytest

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def manifest():
    return json.loads((FIX / "manifest.json").read_text())


def _gunzip(tmp_path_factory, name):
    out = tmp_path_factory.mktemp("img") / name.replace(".gz", "")
    with gzip.open(FIX / name, "rb") as src, open(out, "wb") as dst:
        shutil.copyfileobj(src, dst)
    out.chmod(0o444)  # tests run against read-only evidence, like production
    return out


@pytest.fixture(scope="session")
def mixed_raw(tmp_path_factory):
    return _gunzip(tmp_path_factory, "mixed_mbr.raw.gz")


@pytest.fixture(scope="session")
def mixed_e01():
    return FIX / "mixed_mbr.E01"


@pytest.fixture(scope="session")
def gpt_raw(tmp_path_factory):
    return _gunzip(tmp_path_factory, "gpt_exfat.raw.gz")


@pytest.fixture(scope="session")
def mixed_source(mixed_raw):
    from dfengine.image import open_image

    src = open_image(mixed_raw)
    yield src
    src.close()


@pytest.fixture(scope="session")
def volumes(mixed_source):
    from dfengine.volumes import analyze_volumes

    return analyze_volumes(mixed_source)


def fs_at(source, volumes, fs_type):
    from dfengine.fs import FileSystem

    vol = next(v for v in volumes[1] if v.fs_type == fs_type)
    return FileSystem(source, vol.offset)


@pytest.fixture(scope="session")
def ntfs(mixed_source, volumes):
    return fs_at(mixed_source, volumes, "NTFS")


@pytest.fixture(scope="session")
def fat(mixed_source, volumes):
    return fs_at(mixed_source, volumes, "FAT32")


@pytest.fixture(scope="session")
def ext4(mixed_source, volumes):
    return fs_at(mixed_source, volumes, "EXT4")
