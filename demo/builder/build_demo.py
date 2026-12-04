"""Build the synthetic evidence for training case DFIR-2026-001,
"Suspicious Data Exfiltration Investigation".

EVERYTHING HERE IS FICTIONAL AND SYNTHETIC. The company (Halvorsen Dynamics), the
people, the workstation, the USB device and all web addresses are invented. Domains
use the reserved .example TLD; IPs are in TEST-NET-3. The executable is an inert
program that does nothing (see synchelper.c).

How the evidence is made: real file systems built with real tools (mkntfs /
ntfs-3g, mkfs.fat / mtools) under a controlled clock (libfaketime). Windows
artifacts are written by spec-following writers (dfengine.synthetic). Every value
a test or the guided tour relies on is recorded in demo/scenario.json, the ground
truth for the case. The platform's analysis must rediscover these values from the
images. They are never loaded into the database directly.

Usage (repo root):  make demo-build
Outputs: demo/evidence/DFIR-2026-001-E001.E01 (laptop), DFIR-2026-001-E002.E01 (USB),
         demo/scenario.json
"""

import hashlib
import random
import struct
import subprocess
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path[:0] = [str(ROOT / "tools" / "imgbuilder"), str(ROOT / "engine")]
import imgkit as K  # noqa: E402
import samples as S  # noqa: E402
from dfengine.synthetic import regf, winfmt  # noqa: E402

out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "demo"
(out / "evidence").mkdir(parents=True, exist_ok=True)
tmp = Path(tempfile.mkdtemp())
d = K.dt
OSLO = timedelta(hours=1)  # Europe/Oslo is UTC+1 throughout the scenario (before the 29 March DST change)

# ------------------------------------------------------------------ cast & constants
COMPANY = "Halvorsen Dynamics (fictional)"
HOST = "HD-WS-0142"
USER = "jmorrow"
USER_FULL = "Jordan Morrow (fictional)"
SID = "S-1-5-21-3311000000-2026001001-1420142000-1001"
NTFS_SERIAL = 0x7A3E19C24A5B6C7D
NTFS_SERIAL_LNK = NTFS_SERIAL & 0xFFFFFFFF  # what LNK/prefetch record: low 32 bits
USB_VENDOR, USB_PRODUCT, USB_REV = "SanDisk", "Cruzer_Blade", "1.00"
USB_SERIAL = "4C530001230417115234"
USB_FAT_SERIAL = 0x5E1A2B3C
USB_LABEL = "TRANSFER"
USB_DEVCLASS = f"Disk&Ven_{USB_VENDOR}&Prod_{USB_PRODUCT}&Rev_{USB_REV}"
USB_DEVPATH = f"_??_USBSTOR#{USB_DEVCLASS}#{USB_SERIAL}&0#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}"
USB_VOL_GUID = "{7d3c5e9a-1b2f-11f0-a9b1-806e6f6e6963}"
PF_VOLUME = "\\VOLUME{01dc8a1f5e3b7c20-4a5b6c7d}"
UP = f"C:\\Users\\{USER}"

# ------------------------------------------------------------------ scenario timeline (UTC)
T = {
    "os_install": d("2025-11-10T09:30:00"),
    "user_created": d("2025-11-10T09:52:00"),
    "aurora_docs_created": d("2026-02-16T10:05:00"),
    "aurora_docs_modified": d("2026-03-06T15:40:00"),
    "intranet_visit": d("2026-03-09T08:10:00"),
    "specs_opened": d("2026-03-09T08:20:00"),
    "search_1": d("2026-03-10T13:58:00"),
    "search_2": d("2026-03-10T14:03:00"),
    "fileshare_visit": d("2026-03-10T14:15:00"),
    "download_start": d("2026-03-10T14:19:40"),
    "download_end": d("2026-03-10T14:20:05"),
    "dropper_run": d("2026-03-10T14:22:10"),
    "persist_copy": d("2026-03-10T14:24:00"),
    "run_key": d("2026-03-10T14:26:00"),
    "task_registered": d("2026-03-10T14:27:00"),
    "helper_runs": [d("2026-03-10T14:26:30"), d("2026-03-11T08:02:00"), d("2026-03-11T17:47:00"), d("2026-03-11T17:58:00")],
    "careers_visit": d("2026-03-11T17:30:00"),
    "todo_written": d("2026-03-11T17:38:00"),
    "notepad_last": d("2026-03-11T17:40:00"),
    "usb_first_install": d("2026-03-11T17:45:12"),
    "usb_mount": d("2026-03-11T17:45:40"),
    "zip_created": d("2026-03-11T17:49:00"),
    "usb_copy": d("2026-03-11T17:52:00"),
    "usb_folder_opened": d("2026-03-11T17:53:00"),
    "usb_xlsx_opened": d("2026-03-11T17:54:00"),
    "usb_zip_deleted": d("2026-03-11T17:59:00"),
    "usb_removed": d("2026-03-11T18:05:30"),
    "zip_recycled": d("2026-03-11T18:08:00"),
    "todo_deleted": d("2026-03-11T18:10:00"),
    "clear_history_visit": d("2026-03-11T18:12:00"),
    "shutdown": d("2026-03-11T18:30:00"),
    "timestomp_value": d("2021-06-14T07:12:44"),
}

# ------------------------------------------------------------------ document payloads
specs_docx = S.docx("Project Aurora — Technical Specification", "a.lindqvist", "a.lindqvist",
                    T["aurora_docs_created"], T["aurora_docs_modified"],
                    ["CONFIDENTIAL — Halvorsen Dynamics (fictional) internal use only.",
                     "Project Aurora: sensor-fusion module, revision C.",
                     "This document is synthetic training material for DFIR-2026-001."])
clients_xlsx = S.xlsx("Customer List Q1", "k.berg", "jmorrow", T["aurora_docs_created"], T["aurora_docs_modified"],
                      [["Customer", "Contact", "Annual value (fictional)"],
                       ["Nordlys Marine AS (fictional)", "ops@nordlys.example", "1 200 000"],
                       ["Fjellvind Energy (fictional)", "buy@fjellvind.example", "860 000"],
                       ["Kystlinje Logistics (fictional)", "it@kystlinje.example", "430 000"]])
roadmap_pdf = S.pdf("Aurora Roadmap 2026", "a.lindqvist",
                    ["Aurora roadmap (fictional)", "Q2: field trials", "Q3: production",
                     "SYNTHETIC TRAINING DOCUMENT - DFIR-2026-001"],
                    T["aurora_docs_created"], T["aurora_docs_modified"])
cv_pdf = S.pdf("Curriculum Vitae - Jordan Morrow", "jmorrow",
               ["Jordan Morrow (fictional person)", "Application: Senior Engineer, Kestrel Analytics (fictional)",
                "SYNTHETIC TRAINING DOCUMENT - DFIR-2026-001"], d("2026-03-08T19:00:00"), d("2026-03-11T17:20:00"))
todo_txt = ("Friday\r\n- copy aurora folder to stick\r\n- clear chrome\r\n- reply to Kestrel recruiter\r\n"
            "[synthetic training data - DFIR-2026-001]\r\n").encode()
whiteboard_jpg = S.jpeg(width=480, height=320, seed=2026, text="AURORA whiteboard",
                        exif={"make": "FictionalCam", "model": "FC-100 (fictional)",
                              "datetime_original": "2026:03:06 14:02:11", "software": "SYNTHETIC demo"})
usb_photo_jpg = S.jpeg(width=400, height=300, seed=2027, text="rack photo",
                       exif={"make": "FictionalCam", "model": "FC-100 (fictional)", "datetime_original": "2026:03:11 17:31:02"})
aurora_zip = S.zip_archive([("Aurora/Project_Aurora_Specs.docx", specs_docx), ("Aurora/Customer_List_Q1.xlsx", clients_xlsx),
                            ("Aurora/Aurora_Roadmap.pdf", roadmap_pdf)], T["zip_created"])
helper_ini = (b"[upload]\r\nendpoint=https://upload.files-share.example/api/v2/chunk\r\n"
              b"watch=E:\\\r\nfilter=*.docx;*.xlsx;*.pdf;*.zip\r\n; synthetic training data - DFIR-2026-001\r\n")
zone_id = (b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://files-share.example/\r\n"
           b"HostUrl=https://files-share.example/dl/sync_helper.exe\r\n")


# ------------------------------------------------------------------ inert PE
def build_pe() -> bytes:
    work = tmp / "pe"
    work.mkdir()
    rnd = random.Random(2026001)
    blob = bytes(rnd.getrandbits(8) for _ in range(16384))
    (work / "blob.inc").write_text(",".join(str(b) for b in blob))
    (work / "synchelper.c").write_text((HERE / "synchelper.c").read_text())
    exe = work / "synchelper.exe"
    K.run(["x86_64-w64-mingw32-gcc", "-O2", "-s", "-mwindows", "-o", str(exe), str(work / "synchelper.c"),
           "-Wl,--no-insert-timestamp", "-Wl,--build-id=none"])
    return exe.read_bytes()


helper_exe = build_pe()


# ------------------------------------------------------------------ registry hives
def ftb(t):
    return winfmt.ft(t).to_bytes(8, "little")


def hive_system() -> bytes:
    r = regf.Key("ROOT", T["os_install"])
    r.key("Select").dword("Current", 1).dword("Default", 1).dword("LastKnownGood", 1)
    cs = "ControlSet001"
    r.key(f"{cs}\\Control\\ComputerName\\ComputerName", T["os_install"]).sz("ComputerName", HOST)
    tz = r.key(f"{cs}\\Control\\TimeZoneInformation", T["os_install"])
    tz.dword("Bias", -60).dword("ActiveTimeBias", -60).sz("TimeZoneKeyName", "W. Europe Standard Time")
    tz.sz("StandardName", "@tzres.dll,-321").sz("DaylightName", "@tzres.dll,-320")
    r.key(f"{cs}\\Control\\Windows", T["shutdown"]).binary("ShutdownTime", ftb(T["shutdown"]))
    inst = r.key(f"{cs}\\Enum\\USBSTOR\\{USB_DEVCLASS}\\{USB_SERIAL}&0", T["usb_first_install"])
    inst.sz("FriendlyName", "SanDisk Cruzer Blade USB Device").sz("Service", "disk")
    props = f"{cs}\\Enum\\USBSTOR\\{USB_DEVCLASS}\\{USB_SERIAL}&0\\Properties\\{{83da6326-97a6-4088-9453-a1923f573b29}}"
    for code, t in (("0064", T["usb_first_install"]), ("0065", T["usb_first_install"]),
                    ("0066", T["usb_mount"]), ("0067", T["usb_removed"])):
        r.key(f"{props}\\{code}", t).binary("", ftb(t))
    md = r.key("MountedDevices", T["usb_mount"])
    md.binary("\\DosDevices\\C:", struct.pack("<IQ", 0x5A1E0142, 1 * K.MiB))
    usb_ref = ("_??_USBSTOR#" + USB_DEVCLASS + "#" + USB_SERIAL + "&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}").encode("utf-16-le")
    md.binary("\\DosDevices\\E:", usb_ref)
    md.binary(f"\\??\\Volume{USB_VOL_GUID}", usb_ref)
    sp = r.key(f"{cs}\\Services\\Spooler", T["os_install"])
    sp.sz("ImagePath", "%SystemRoot%\\System32\\spoolsv.exe", expand=True).dword("Start", 2).dword("Type", 16)
    return regf.build_hive(r, "\\REGISTRY\\MACHINE\\SYSTEM")


def hive_software() -> bytes:
    r = regf.Key("ROOT", T["os_install"])
    cv = r.key("Microsoft\\Windows NT\\CurrentVersion", T["os_install"])
    cv.sz("ProductName", "Windows 10 Pro").sz("DisplayVersion", "23H2").sz("CurrentBuild", "22631")
    cv.sz("EditionID", "Professional").sz("RegisteredOwner", USER).sz("RegisteredOrganization", COMPANY)
    cv.dword("InstallDate", int(T["os_install"].timestamp()))
    r.key(f"Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{SID}", T["user_created"]).sz(
        "ProfileImagePath", UP, expand=True)
    r.key("Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-18", T["os_install"]).sz(
        "ProfileImagePath", "%systemroot%\\system32\\config\\systemprofile", expand=True)
    r.key("Microsoft\\Windows\\CurrentVersion\\Run", T["os_install"]).sz(
        "SecurityHealth", "%windir%\\system32\\SecurityHealthSystray.exe", expand=True)
    r.key(f"Microsoft\\Windows NT\\CurrentVersion\\EMDMgmt\\{USB_DEVPATH}{USB_LABEL}_{USB_FAT_SERIAL}", T["usb_mount"])
    wpd = ("WPDBUSENUMROOT#UMB#2&37C186B&0&STORAGE#VOLUME#_??_USBSTOR#" + USB_DEVCLASS.upper() + "#" + USB_SERIAL + "&0#")
    r.key(f"Microsoft\\Windows Portable Devices\\Devices\\{wpd}", T["usb_mount"]).sz("FriendlyName", f"{USB_LABEL} (E:)")
    return regf.build_hive(r, "\\REGISTRY\\MACHINE\\SOFTWARE")


def hive_sam() -> bytes:
    r = regf.Key("ROOT", T["os_install"])
    names = r.key("SAM\\Domains\\Account\\Users\\Names", T["user_created"])
    for n in ("Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount"):
        names.key(n, T["os_install"])
    names.key(USER, T["user_created"])
    return regf.build_hive(r, "\\REGISTRY\\MACHINE\\SAM")


def userassist(run_count: int, last) -> bytes:
    b = bytearray(72)
    struct.pack_into("<IIII", b, 0, 0, run_count, run_count, 60_000 * run_count)
    struct.pack_into("<Q", b, 60, winfmt.ft(last))
    return bytes(b)


def rot13(s: str) -> str:
    import codecs

    return codecs.encode(s, "rot13")


def hive_ntuser() -> bytes:
    r = regf.Key("ROOT", T["user_created"])
    exp = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
    r.key("Software\\Microsoft\\Windows\\CurrentVersion\\Run", T["run_key"]).sz(
        "SyncHelper", f"{UP}\\AppData\\Roaming\\SyncHelper\\synchelper.exe --background")
    ua = r.key(f"{exp}\\UserAssist\\{{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}}\\Count", T["usb_xlsx_opened"])
    ua.binary(rot13(f"{UP}\\Downloads\\sync_helper.exe"), userassist(1, T["dropper_run"]))
    ua.binary(rot13("{6D809377-6AF0-444B-8957-A3773F02200E}\\Google\\Chrome\\Application\\chrome.exe"),
              userassist(41, T["clear_history_visit"] - timedelta(minutes=1)))
    ua.binary(rot13("{F38BF404-1D43-42F2-9305-67DE0B28FC23}\\notepad.exe"), userassist(3, T["notepad_last"]))
    ua.binary(rot13("{F38BF404-1D43-42F2-9305-67DE0B28FC23}\\explorer.exe"), userassist(12, T["usb_folder_opened"]))
    rd = r.key(f"{exp}\\RecentDocs", T["usb_xlsx_opened"])
    docs = ["Customer_List_Q1.xlsx", "Aurora", "todo_friday.txt", "Project_Aurora_Specs.docx"]
    for i, name in enumerate(docs):
        rd.binary(str(i), (name + "\x00").encode("utf-16-le") + b"\x00" * 6)
    rd.binary("MRUListEx", b"".join(struct.pack("<I", i) for i in range(len(docs))) + b"\xff\xff\xff\xff")
    r.key(f"{exp}\\RunMRU", T["usb_folder_opened"]).sz("a", "E:\\\\1").sz("MRUList", "a")
    r.key(f"{exp}\\TypedPaths", T["usb_folder_opened"]).sz("url1", "E:\\Aurora")
    r.key(f"{exp}\\MountPoints2\\{USB_VOL_GUID}", T["usb_mount"])
    return regf.build_hive(r, f"\\??\\{UP}\\ntuser.dat")


# ------------------------------------------------------------------ browser / prefetch / lnk
def chrome_history() -> bytes:
    p = tmp / "History"
    s1 = "https://www.google.com/search?q=free+large+file+transfer+no+account"
    s2 = "https://www.google.com/search?q=can+my+employer+see+usb+file+copies"
    winfmt.chromium_history(
        p,
        visits=[
            {"url": "https://intranet.halvorsen.example/projects/aurora", "title": "Project Aurora - Intranet (fictional)",
             "time": T["intranet_visit"], "transition": 1},
            {"url": s1, "title": "free large file transfer no account - Google Search", "time": T["search_1"]},
            {"url": s2, "title": "can my employer see usb file copies - Google Search", "time": T["search_2"]},
            {"url": "https://files-share.example/", "title": "FileShare Pro (fictional)", "time": T["fileshare_visit"]},
            {"url": "https://files-share.example/dl/sync_helper.exe", "title": "", "time": T["download_start"]},
            {"url": "https://careers.kestrel-analytics.example/apply", "title": "Careers - Kestrel Analytics (fictional)",
             "time": T["careers_visit"], "transition": 1},
            {"url": "chrome://settings/clearBrowserData", "title": "Settings - Clear browsing data",
             "time": T["clear_history_visit"], "transition": 1},
        ],
        downloads=[{"url": "https://files-share.example/dl/sync_helper.exe",
                    "target": f"{UP}\\Downloads\\sync_helper.exe", "start": T["download_start"],
                    "end": T["download_end"], "size": len(helper_exe), "mime": "application/x-msdownload",
                    "referrer": "https://files-share.example/", "opened": True}],
        searches=[{"url": s1, "term": "free large file transfer no account"},
                  {"url": s2, "term": "can my employer see usb file copies"}],
    )
    return p.read_bytes()


def pf(exe: str, rel_device_path: str, runs, count, refs) -> tuple[str, bytes]:
    dev = PF_VOLUME + rel_device_path.upper()
    data = winfmt.prefetch_v30(exe, dev, runs, count, [PF_VOLUME + r.upper() for r in refs] + [dev],
                               PF_VOLUME, NTFS_SERIAL_LNK, T["os_install"])
    return f"{exe.upper()}-{winfmt.prefetch_hash(dev):08X}.pf", data


prefetch = [
    pf("SYNC_HELPER.EXE", f"\\USERS\\{USER}\\DOWNLOADS\\SYNC_HELPER.EXE", [T["dropper_run"]], 1,
       ["\\WINDOWS\\SYSTEM32\\NTDLL.DLL", "\\WINDOWS\\SYSTEM32\\KERNEL32.DLL"]),
    pf("SYNCHELPER.EXE", f"\\USERS\\{USER}\\APPDATA\\ROAMING\\SYNCHELPER\\SYNCHELPER.EXE", T["helper_runs"], 4,
       ["\\WINDOWS\\SYSTEM32\\NTDLL.DLL", "\\WINDOWS\\SYSTEM32\\KERNEL32.DLL",
        f"\\USERS\\{USER}\\APPDATA\\ROAMING\\SYNCHELPER\\CONFIG.INI"]),
    pf("NOTEPAD.EXE", "\\WINDOWS\\SYSTEM32\\NOTEPAD.EXE", [T["todo_written"], T["notepad_last"], d("2026-03-04T09:12:00")], 3,
       ["\\WINDOWS\\SYSTEM32\\NTDLL.DLL", f"\\USERS\\{USER}\\DOCUMENTS\\TODO_FRIDAY.TXT"]),
    pf("CHROME.EXE", "\\PROGRAM FILES\\GOOGLE\\CHROME\\APPLICATION\\CHROME.EXE",
       [T["clear_history_visit"] - timedelta(minutes=1), T["careers_visit"], T["fileshare_visit"], T["intranet_visit"]], 41,
       ["\\WINDOWS\\SYSTEM32\\NTDLL.DLL"]),
]

lnks = {
    "Project_Aurora_Specs.docx.lnk": winfmt.lnk(f"{UP}\\Documents\\Project Aurora\\Project_Aurora_Specs.docx",
                                                T["aurora_docs_created"], T["aurora_docs_modified"], T["specs_opened"],
                                                len(specs_docx), drive_type=3, volume_serial=NTFS_SERIAL_LNK,
                                                volume_label="OS", machine_id=HOST.lower()),
    "todo_friday.txt.lnk": winfmt.lnk(f"{UP}\\Documents\\todo_friday.txt", T["todo_written"], T["todo_written"],
                                      T["notepad_last"], len(todo_txt), drive_type=3, volume_serial=NTFS_SERIAL_LNK,
                                      volume_label="OS", machine_id=HOST.lower()),
    "Aurora.lnk": winfmt.lnk("E:\\Aurora", T["usb_copy"], T["usb_copy"], T["usb_folder_opened"], 0, drive_type=2,
                             volume_serial=USB_FAT_SERIAL, volume_label=USB_LABEL, machine_id=HOST.lower(),
                             attributes=0x10),
    "Customer_List_Q1.xlsx.lnk": winfmt.lnk("E:\\Aurora\\Customer_List_Q1.xlsx", T["usb_copy"], T["aurora_docs_modified"],
                                            T["usb_xlsx_opened"], len(clients_xlsx), drive_type=2,
                                            volume_serial=USB_FAT_SERIAL, volume_label=USB_LABEL, machine_id=HOST.lower()),
}

# ------------------------------------------------------------------ laptop NTFS volume
NTFS_START, NTFS_SIZE = 1 * K.MiB, 192 * K.MiB
LAPTOP_SIZE = NTFS_START + NTFS_SIZE + 1 * K.MiB
ntfs = K.NTFSVolume(tmp / "os.img", NTFS_SIZE, "OS", serial=NTFS_SERIAL)
docs = f"/Users/{USER}/Documents"
appdata = f"/Users/{USER}/AppData"
evtx_inputs = sorted((HERE / "inputs" / "evtx").glob("*.evtx"))

with ntfs.mounted(T["os_install"]):
    for p in ("/Windows/System32/config", "/Windows/System32/winevt/Logs", "/Windows/System32/Tasks", "/Windows/Prefetch",
              "/Program Files", "/ProgramData", f"/Users/Public", f"/Users/{USER}/Desktop", f"/Users/{USER}/Downloads",
              f"/Users/{USER}/Pictures", f"{appdata}/Local/Google/Chrome/User Data/Default",
              f"{appdata}/Roaming/Microsoft/Windows/Recent", f"/$Recycle.Bin/{SID}"):
        ntfs.mkdir(p)
    ntfs.write("/SYNTHETIC_EVIDENCE_README.txt",
               b"This disk image is SYNTHETIC training evidence for case DFIR-2026-001.\r\n"
               b"All people, companies, devices and addresses are fictional.\r\n", T["os_install"])
    ntfs.write("/Windows/System32/config/SAM", hive_sam(), T["user_created"])
    ntfs.write(f"/Users/{USER}/Desktop/desktop.ini", b"[.ShellClassInfo]\r\n", T["user_created"])
    for f in evtx_inputs:
        ntfs.write(f"/Windows/System32/winevt/Logs/{f.name}", f.read_bytes(), T["shutdown"])

    # Project Aurora documents (legitimately present: the user is on the project)
    ntfs.write(f"{docs}/Project Aurora/Project_Aurora_Specs.docx", specs_docx, T["aurora_docs_created"])
    ntfs.write(f"{docs}/Project Aurora/Customer_List_Q1.xlsx", clients_xlsx, T["aurora_docs_created"])
    ntfs.write(f"{docs}/Project Aurora/Aurora_Roadmap.pdf", roadmap_pdf, T["aurora_docs_created"])
    ntfs.write(f"/Users/{USER}/Pictures/whiteboard.jpg", whiteboard_jpg, d("2026-03-06T14:05:00"))
    ntfs.write(f"{docs}/cv_jmorrow.pdf", cv_pdf, d("2026-03-11T17:20:00"))
    ntfs.write(f"{appdata}/Roaming/Microsoft/Windows/Recent/Project_Aurora_Specs.docx.lnk",
               lnks["Project_Aurora_Specs.docx.lnk"], T["specs_opened"])

    # Download + execution + persistence
    ntfs.write(f"/Users/{USER}/Downloads/sync_helper.exe", helper_exe, T["download_end"])
    ntfs.write_ads(f"/Users/{USER}/Downloads/sync_helper.exe", "Zone.Identifier", zone_id)
    ntfs.write(f"{appdata}/Roaming/SyncHelper/synchelper.exe", helper_exe, T["persist_copy"])
    ntfs.write(f"{appdata}/Roaming/SyncHelper/config.ini", helper_ini, T["persist_copy"])
    ntfs.set_attrib(f"{appdata}/Roaming/SyncHelper/synchelper.exe", 0x2 | 0x20)  # hidden
    ntfs.set_si_times(f"{appdata}/Roaming/SyncHelper/synchelper.exe", T["timestomp_value"], T["timestomp_value"],
                      T["timestomp_value"], T["timestomp_value"])
    ntfs.write("/Windows/System32/Tasks/SyncHelperUpdate",
               winfmt.task_xml("SyncHelperUpdate", f"HD\\{USER}", T["task_registered"],
                               f"{UP}\\AppData\\Roaming\\SyncHelper\\synchelper.exe", "--update", hidden=True),
               T["task_registered"])

    # Day 2: notes, USB activity
    ntfs.write(f"{docs}/todo_friday.txt", todo_txt, T["todo_written"])
    ntfs.write(f"{appdata}/Roaming/Microsoft/Windows/Recent/todo_friday.txt.lnk", lnks["todo_friday.txt.lnk"],
               T["notepad_last"])
    ntfs.write(f"{docs}/aurora_backup.zip", aurora_zip, T["zip_created"])
    ntfs.write(f"{appdata}/Roaming/Microsoft/Windows/Recent/Aurora.lnk", lnks["Aurora.lnk"], T["usb_folder_opened"])
    ntfs.write(f"{appdata}/Roaming/Microsoft/Windows/Recent/Customer_List_Q1.xlsx.lnk",
               lnks["Customer_List_Q1.xlsx.lnk"], T["usb_xlsx_opened"])

    # Clean-up attempts: zip → Recycle Bin, todo list permanently deleted
    ntfs.set_clock(T["zip_recycled"])
    ntfs.write(f"/$Recycle.Bin/{SID}/$IA7K2Q9.zip",
               winfmt.recycle_i_v2(f"{UP}\\Documents\\aurora_backup.zip", len(aurora_zip), T["zip_recycled"]))
    ntfs.p(f"{docs}/aurora_backup.zip").rename(ntfs.p(f"/$Recycle.Bin/{SID}/$RA7K2Q9.zip"))
    ntfs.delete(f"{docs}/todo_friday.txt", T["todo_deleted"])

    # Browser history, prefetch, hives (written last = as at shutdown)
    ntfs.write(f"{appdata}/Local/Google/Chrome/User Data/Default/History", chrome_history(), T["clear_history_visit"])
    for name, data in prefetch:
        ntfs.write(f"/Windows/Prefetch/{name}", data, T["shutdown"])
    ntfs.write("/Windows/System32/config/SYSTEM", hive_system(), T["shutdown"])
    ntfs.write("/Windows/System32/config/SOFTWARE", hive_software(), T["shutdown"])
    ntfs.write(f"/Users/{USER}/NTUSER.DAT", hive_ntuser(), T["shutdown"])

# Residual data in free clusters (an older, since-overwritten file): carvable, not in the MFT.
residual_pdf = S.pdf("Aurora pricing draft", "k.berg", ["Aurora pricing draft (fictional)", "SYNTHETIC - DFIR-2026-001"],
                     d("2026-01-20T12:00:00"), d("2026-01-21T09:00:00"))
free = ntfs.cluster_runs_free(min_clusters=64)
carve_cl = free[-1][1] - 48
K.write_at(ntfs.img, carve_cl * 4096, residual_pdf)
carve_cl2 = carve_cl - 24
K.write_at(ntfs.img, carve_cl2 * 4096, whiteboard_jpg)

laptop = tmp / "laptop.raw"
K.make_disk(laptop, LAPTOP_SIZE, "gpt", [{"start": NTFS_START, "size": NTFS_SIZE,
                                          "type": "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", "name": "Basic data partition"}])
K.place(laptop, ntfs.img, NTFS_START)

# ------------------------------------------------------------------ USB FAT32 volume (local-time timestamps!)
USB_START, USB_FS_SIZE = 1 * K.MiB, 64 * K.MiB
USB_SIZE = USB_START + USB_FS_SIZE
fat = K.FATVolume(tmp / "usb.img", USB_FS_SIZE, USB_LABEL, USB_FAT_SERIAL, fat=32, cluster_sectors=1)
L = lambda t: t + OSLO  # noqa: E731  FAT stores the writing machine's local wall-clock time
fat.mkdir("/Aurora", L(T["usb_copy"]))
fat.mkdir("/personal", L(d("2026-02-01T18:00:00")))
fat.write("/personal/cv_jmorrow.pdf", cv_pdf, L(d("2026-03-11T17:21:00")))
fat.write("/personal/rack.jpg", usb_photo_jpg, L(d("2026-03-11T17:32:00")))
fat.write("/Aurora/Project_Aurora_Specs.docx", specs_docx, L(T["usb_copy"]))
fat.write("/Aurora/Customer_List_Q1.xlsx", clients_xlsx, L(T["usb_copy"]))
fat.write("/Aurora/Aurora_Roadmap.pdf", roadmap_pdf, L(T["usb_copy"]))
fat.write("/Aurora/aurora_backup.zip", aurora_zip, L(T["usb_copy"]))
fat.delete("/Aurora/aurora_backup.zip", L(T["usb_zip_deleted"]))
usb_carve = S.png(width=260, height=180, seed=2028)
usb_carve_off = fat.last_clusters_offset(len(usb_carve))
K.write_at(fat.img, usb_carve_off, usb_carve)
usb = tmp / "usb.raw"
K.make_disk(usb, USB_SIZE, "dos", [{"start": USB_START, "size": USB_FS_SIZE, "type": "c"}])
K.place(usb, fat.img, USB_START)


# ------------------------------------------------------------------ package + ground truth
def sha(b):
    return hashlib.sha256(b).hexdigest()


laptop_sha, usb_sha = K.sha256_file(laptop), K.sha256_file(usb)
for f in (out / "evidence").glob("DFIR-2026-001-E00*.E??"):
    f.unlink()
e1 = K.to_e01(laptop, out / "evidence" / "DFIR-2026-001-E001",
              {"case_number": "DFIR-2026-001", "evidence_number": "E001", "examiner": "SYNTHETIC demo builder",
               "description": f"SYNTHETIC laptop {HOST} (fictional)", "notes": "Synthetic training evidence"})
e2 = K.to_e01(usb, out / "evidence" / "DFIR-2026-001-E002",
              {"case_number": "DFIR-2026-001", "evidence_number": "E002", "examiner": "SYNTHETIC demo builder",
               "description": "SYNTHETIC USB stick SanDisk Cruzer Blade (fictional)", "notes": "Synthetic training evidence",
               "media_type": "removable"})

iso = lambda t: t.isoformat()  # noqa: E731
scenario = {
    "synthetic": True,
    "notice": "Fictional, synthetic training evidence. No real person, organisation or device is depicted.",
    "case": {"case_number": "DFIR-2026-001", "title": "Suspicious Data Exfiltration Investigation",
             "source_timezone": "Europe/Oslo", "classification": "TRAINING",
             "description": ("Training scenario (synthetic). Halvorsen Dynamics (fictional) suspects that confidential "
                             "Project Aurora files left the company on a USB stick shortly before an employee's "
                             "resignation. Examine the workstation image and the recovered USB stick.")},
    "evidence": [
        {"evidence_number": "DFIR-2026-001-E001", "label": f"Workstation {HOST} — system disk",
         "files": [p.name for p in e1], "media_sha256": laptop_sha, "media_size": LAPTOP_SIZE, "kind": "DISK",
         "source_make": "SyntheticDisk", "source_model": "SD-256 (fictional)", "source_serial": "SYN-0142-0001",
         "acquired_by": "Demo builder (synthetic)", "acquisition_tool": "ewfacquire (libewf)",
         "acquisition_method": "Synthetic image built from scratch; not acquired from a real device"},
        {"evidence_number": "DFIR-2026-001-E002", "label": "USB stick 'TRANSFER' (SanDisk Cruzer Blade)",
         "files": [p.name for p in e2], "media_sha256": usb_sha, "media_size": USB_SIZE, "kind": "REMOVABLE",
         "source_make": "SanDisk", "source_model": "Cruzer Blade", "source_serial": USB_SERIAL,
         "acquired_by": "Demo builder (synthetic)", "acquisition_tool": "ewfacquire (libewf)",
         "acquisition_method": "Synthetic image built from scratch; not acquired from a real device"},
    ],
    "evtx_supplied": [f.name for f in evtx_inputs],
    "ground_truth": {
        "computer_name": HOST, "user": USER, "user_sid": SID, "timezone": "W. Europe Standard Time",
        "ntfs_volume_serial": f"{NTFS_SERIAL:016X}",
        "usb": {"vendor": USB_VENDOR, "product": USB_PRODUCT.replace("_", " "), "serial": USB_SERIAL,
                "volume_label": USB_LABEL, "volume_serial": f"{USB_FAT_SERIAL >> 16:04X}-{USB_FAT_SERIAL & 0xFFFF:04X}",
                "first_install": iso(T["usb_first_install"]), "last_arrival": iso(T["usb_mount"]),
                "last_removal": iso(T["usb_removed"]), "drive_letter": "E:"},
        "download": {"url": "https://files-share.example/dl/sync_helper.exe",
                     "target": f"{UP}\\Downloads\\sync_helper.exe", "end": iso(T["download_end"])},
        "suspicious_exe": {"sha256": sha(helper_exe),
                           "paths": [f"/Users/{USER}/Downloads/sync_helper.exe",
                                     f"{appdata}/Roaming/SyncHelper/synchelper.exe"],
                           "timestomped_path": f"{appdata}/Roaming/SyncHelper/synchelper.exe",
                           "si_created": iso(T["timestomp_value"]), "fn_created": iso(T["persist_copy"]),
                           "persistence": {"run_key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SyncHelper",
                                           "task": "\\SyncHelperUpdate"},
                           "prefetch_run_count": 4},
        "shared_files_laptop_and_usb": {"Project_Aurora_Specs.docx": sha(specs_docx),
                                        "Customer_List_Q1.xlsx": sha(clients_xlsx), "Aurora_Roadmap.pdf": sha(roadmap_pdf),
                                        "cv_jmorrow.pdf": sha(cv_pdf)},
        "lnk_to_usb": ["E:\\Aurora", "E:\\Aurora\\Customer_List_Q1.xlsx"],
        "recycle_bin": {"original_path": f"{UP}\\Documents\\aurora_backup.zip", "deleted": iso(T["zip_recycled"]),
                        "sha256": sha(aurora_zip)},
        "deleted_laptop": {"path": f"{docs}/todo_friday.txt", "sha256": sha(todo_txt), "deleted": iso(T["todo_deleted"])},
        "deleted_usb": {"path": "/Aurora/aurora_backup.zip", "sha256": sha(aurora_zip)},
        "carvable_laptop": [{"offset": NTFS_START + carve_cl * 4096, "sha256": sha(residual_pdf), "type": "pdf"},
                            {"offset": NTFS_START + carve_cl2 * 4096, "sha256": sha(whiteboard_jpg), "type": "jpeg"}],
        "carvable_usb": [{"offset": USB_START + usb_carve_off, "sha256": sha(usb_carve), "type": "png"}],
        "usb_fat_times_are_local": "Europe/Oslo (UTC+01:00)",
        "timeline_utc": {k: (iso(v) if not isinstance(v, list) else [iso(x) for x in v]) for k, v in T.items()},
    },
}
K.write_manifest(out / "scenario.json", scenario)
K.chown_to_host(out)
print("demo evidence written:", *(p.name for p in e1 + e2))
