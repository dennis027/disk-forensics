from datetime import datetime, timezone

import pytest

from dfengine.artifacts import browsers, lnk, match_rule, prefetch, recycle, registry, tasks, user_from_path
from dfengine.synthetic import regf, winfmt

T = datetime(2026, 3, 9, 18, 42, 7, tzinfo=timezone.utc)


def dt(s):
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)


# ------------------------------------------------------------------ discovery
@pytest.mark.parametrize("path,parser", [
    ("/Windows/System32/config/SYSTEM", "registry_system"),
    ("/Users/mkessler/NTUSER.DAT", "registry_ntuser"),
    ("/Windows/Prefetch/SYNC_HELPER.EXE-1A2B3C4D.pf", "prefetch"),
    ("/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IAB12CD.xlsx", "recycle_bin"),
    ("/Users/x/AppData/Local/Google/Chrome/User Data/Default/History", "chromium_history"),
    ("/Users/x/AppData/Roaming/Microsoft/Windows/Recent/a.lnk", "lnk"),
    ("/Windows/System32/winevt/Logs/Security.evtx", "evtx"),
    ("/Users/x/Documents/report.docx", "ooxml_meta"),
])
def test_discovery_rules(path, parser):
    assert match_rule(path)[1] == parser


def test_user_from_path():
    assert user_from_path("/Users/mkessler/NTUSER.DAT") == "mkessler"
    assert user_from_path("/$Recycle.Bin/S-1-5-21-1-2-3-1001/$I1.txt") == "S-1-5-21-1-2-3-1001"


# ------------------------------------------------------------------ registry
def _system_hive(tmp_path):
    root = regf.Key("ROOT", T)
    root.key("Select").dword("Current", 1)
    root.key("ControlSet001\\Control\\ComputerName\\ComputerName").sz("ComputerName", "HD-WS-0142")
    root.key("ControlSet001\\Control\\TimeZoneInformation").sz("TimeZoneKeyName", "Pacific Standard Time").dword("Bias", 480)
    dev = root.key("ControlSet001\\Enum\\USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\\4C530001230517115443&0", T)
    dev.sz("FriendlyName", "SanDisk Cruzer Blade USB Device")
    props = "ControlSet001\\Enum\\USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\\4C530001230517115443&0\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}"
    root.key(props + "\\0064").binary("", winfmt.ft(dt("2026-03-02T10:15:00")).to_bytes(8, "little"))
    root.key(props + "\\0066").binary("", winfmt.ft(T).to_bytes(8, "little"))
    root.key("MountedDevices").binary("\\DosDevices\\E:", "_??_USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00#4C530001230517115443&0#{53f56307}".encode("utf-16-le"))
    p = tmp_path / "SYSTEM"
    p.write_bytes(regf.build_hive(root, "\\SystemRoot\\System32\\Config\\SYSTEM"))
    return p


def test_regf_writer_output_parses_and_usb_extracted(tmp_path):
    out = registry.parse_system(_system_hive(tmp_path))
    assert out.status in ("OK", "PARTIAL"), out.messages
    info = next(r for r in out.records if r.artifact_type == "SYSTEM_INFO").data
    assert info["computer_name"] == "HD-WS-0142"
    assert info["timezone"] == "Pacific Standard Time"
    usb = next(r for r in out.records if r.artifact_type == "USB_DEVICE")
    assert usb.data["vendor"] == "SanDisk" and usb.data["product"] == "Cruzer Blade"
    assert usb.data["serial"] == "4C530001230517115443&0"
    assert usb.data["last_arrival"] == T.isoformat()
    assert usb.data["first_install"].startswith("2026-03-02T10:15:00")
    assert {h.category for h in usb.timeline} == {"USB"}
    md = next(r for r in out.records if r.artifact_type == "MOUNTED_DEVICE")
    assert md.data["mount_point"] == "E:" and md.data["usb_serial"] == "4C530001230517115443"


def test_ntuser_userassist_runkey_recentdocs(tmp_path):
    root = regf.Key("ROOT", T)
    base = "Software\\Microsoft\\Windows\\CurrentVersion"
    root.key(base + "\\Run", T).sz("SyncHelper", "C:\\Users\\mk\\AppData\\Roaming\\SyncHelper\\sync_helper.exe")
    import codecs
    import struct

    ua = bytearray(72)
    struct.pack_into("<I", ua, 4, 3)
    struct.pack_into("<Q", ua, 60, winfmt.ft(T))
    root.key(base + "\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count").binary(
        codecs.encode("C:\\Users\\mk\\Downloads\\sync_helper.exe", "rot13"), bytes(ua))
    rd = root.key(base + "\\Explorer\\RecentDocs", T)
    rd.binary("0", "Atlas_Client_List.xlsx\x00".encode("utf-16-le") + b"\x00" * 10)
    rd.binary("MRUListEx", struct.pack("<II", 0, 0xFFFFFFFF))
    p = tmp_path / "NTUSER.DAT"
    p.write_bytes(regf.build_hive(root))
    out = registry.parse_ntuser(p, {"user": "mk"})
    types = {r.artifact_type: r for r in out.records}
    assert types["AUTORUN"].data["notable"] == ["executable in a user-writable location"]
    assert types["USERASSIST"].data["program"].endswith("sync_helper.exe")
    assert types["USERASSIST"].data["run_count"] == 3
    assert types["USERASSIST"].primary_ts == T
    assert types["RECENT_DOC"].data["name"] == "Atlas_Client_List.xlsx"


def test_registry_garbage_fails_cleanly(tmp_path):
    p = tmp_path / "bad"
    p.write_bytes(b"not a hive" * 100)
    assert registry.parse_system(p).status == "FAILED"


# ------------------------------------------------------------------ LNK
def test_lnk_round_trip():
    data = winfmt.lnk("E:\\Atlas\\Atlas_Client_List.xlsx", T, T, T, 48213, drive_type=2,
                      volume_serial=0x6E1A4F22, volume_label="CRUZER", machine_id="hd-ws-0142")
    out = lnk.parse_lnk(data, {"user": "mk", "lnk_modified": T})
    r = out.records[0].data
    assert out.status == "OK"
    assert r["local_path"] == "E:\\Atlas\\Atlas_Client_List.xlsx"
    assert r["drive_type"] == "removable"
    assert r["volume_serial"] == "6E1A-4F22"
    assert r["volume_label"] == "CRUZER"
    assert r["machine_id"] == "hd-ws-0142"
    assert r["target_size"] == 48213


def test_lnk_rejects_non_lnk():
    assert lnk.parse_lnk(b"\x00" * 100).status == "FAILED"


# ------------------------------------------------------------------ Prefetch
def test_mam_compression_round_trips_with_independent_decoder():
    from dissect.util.compression import lzxpress_huffman

    payload = bytes(range(256)) * 200 + b"tail"
    comp = winfmt.xpress_huffman_compress(payload)
    assert lzxpress_huffman.decompress(comp)[:len(payload)] == payload


def test_prefetch_v30_compressed():
    runs = [dt("2026-03-09T18:20:00"), dt("2026-03-09T18:55:10")]
    data = winfmt.prefetch_v30("SYNC_HELPER.EXE", "\\VOLUME{01d8}\\USERS\\MK\\APPDATA\\ROAMING\\SYNCHELPER\\SYNC_HELPER.EXE",
                               runs, 2, ["\\VOLUME{01d8}\\WINDOWS\\SYSTEM32\\NTDLL.DLL"],
                               "\\VOLUME{01d8a1b2c3d4e5f6-3c2a1b4d}", 0x3C2A1B4D, dt("2025-11-01T08:00:00"))
    assert data[:4] == b"MAM\x04"
    out = prefetch.parse_prefetch(data)
    assert out.status == "OK", out.messages
    r = out.records[0].data
    assert r["executable"] == "SYNC_HELPER.EXE" and r["run_count"] == 2 and r["mam_compressed"]
    assert r["last_run_times"][0].startswith("2026-03-09T18:55:10")
    assert r["volumes"][0]["serial"] == "3C2A1B4D"
    assert "\\VOLUME{01d8}\\WINDOWS\\SYSTEM32\\NTDLL.DLL" in r["referenced_files"]
    assert len(out.records[0].timeline) == 2


# ------------------------------------------------------------------ $I / tasks
def test_recycle_v2():
    out = recycle.parse_i_record(winfmt.recycle_i_v2("C:\\Users\\mk\\Documents\\Atlas.docx", 1234, T),
                                 {"name": "$IAB12CD.docx", "user": "S-1-5-21-1"})
    r = out.records[0].data
    assert r["original_path"] == "C:\\Users\\mk\\Documents\\Atlas.docx"
    assert r["deleted_at"] == T.isoformat() and r["r_file"] == "$RAB12CD.docx"


def test_task_xml():
    out = tasks.parse_task_xml(winfmt.task_xml("SyncHelperUpdate", "HD\\mk", T,
                                               "C:\\Users\\mk\\AppData\\Roaming\\SyncHelper\\sync_helper.exe", "/silent"),
                               {"path": "/windows/system32/tasks/SyncHelperUpdate"})
    r = out.records[0].data
    assert out.status == "OK"
    assert r["actions"][0]["arguments"] == "/silent"
    assert "\\appdata\\" in r["notable_tokens"]


# ------------------------------------------------------------------ browsers
def test_chromium_history(tmp_path):
    p = tmp_path / "History"
    winfmt.chromium_history(
        p,
        visits=[{"url": "https://sendfiles-anon.example/upload", "title": "Upload", "time": T, "transition": 1},
                {"url": "https://www.example-search.test/search?q=delete+usb+history", "title": "search", "time": T}],
        downloads=[{"url": "http://203.0.113.45/dl/sync_helper.exe", "target": "C:\\Users\\mk\\Downloads\\sync_helper.exe",
                    "start": T, "end": T, "size": 9216, "mime": "application/x-msdownload"}],
        searches=[{"url": "https://www.example-search.test/search?q=delete+usb+history", "term": "delete usb history"}],
    )
    out = browsers.parse_chromium(p, {"path": "/users/mk/appdata/local/google/chrome/user data/default/history", "user": "mk"})
    kinds = [r.artifact_type for r in out.records]
    assert kinds.count("WEB_VISIT") == 2 and "WEB_DOWNLOAD" in kinds and "WEB_SEARCH" in kinds
    dl = next(r for r in out.records if r.artifact_type == "WEB_DOWNLOAD")
    assert dl.data["url"] == "http://203.0.113.45/dl/sync_helper.exe" and dl.primary_ts == T
    typed = next(r for r in out.records if r.artifact_type == "WEB_VISIT" and "sendfiles" in r.data["url"])
    assert typed.data["transition"] == "typed"


def test_emdmgmt_label_with_underscores(tmp_path):
    from dfengine.artifacts import registry

    root = regf.Key("ROOT", T)
    base = "Microsoft\\Windows NT\\CurrentVersion\\EMDMgmt\\"
    root.key(base + "_??_USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00#4C530001230417115234&0#"
                    "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}MY_STICK_1578773308")
    p = tmp_path / "SOFTWARE"
    p.write_bytes(regf.build_hive(root))
    recs = [r for r in registry.parse_software(str(p)).records if r.artifact_type == "USB_VOLUME"]
    assert len(recs) == 1
    assert recs[0].data["volume_label"] == "MY_STICK"
    assert recs[0].data["volume_serial"] == "5E1A-2B3C"
    assert recs[0].data["usb_serial"] == "4C530001230417115234"
