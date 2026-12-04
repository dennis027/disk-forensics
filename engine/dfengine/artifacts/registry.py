"""Windows registry hive analysis (regipy)."""

from __future__ import annotations

import codecs
import re
import struct

from ..timeutil import filetime, iso
from . import ArtifactRecord, ParseOutcome, TimelineHint

PARSER_VERSION = "1.0"

DEVPKEY_FIRST_INSTALL = "0064"
DEVPKEY_LAST_ARRIVAL = "0066"
DEVPKEY_LAST_REMOVAL = "0067"
DEVPKEY_GUID = "{83da6326-97a6-4088-9453-a1923f573b29}"

USERASSIST_GUIDS = {
    "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}": "Executable files",
    "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}": "Shortcut files",
}


def _open(path):
    from regipy.registry import RegistryHive

    return RegistryHive(path)


def _key(hive, path):
    try:
        return hive.get_key(path)
    except Exception:
        return None


def _last_write(key):
    try:
        return filetime(key.header.last_modified)
    except Exception:
        return None


def _values(key) -> dict:
    out = {}
    try:
        for v in key.iter_values(as_json=False, trim_values=False):
            out[v.name] = v.value
    except Exception:
        try:
            for v in key.get_values(as_json=False):
                out[v.name] = v.value
        except Exception:
            pass
    return out


def _subkeys(key):
    try:
        return list(key.iter_subkeys())
    except Exception:
        return []


def _as_bytes(v) -> bytes | None:
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, str):
        try:
            return bytes.fromhex(v)
        except ValueError:
            return None
    return None


def _str(v) -> str | None:
    if v is None:
        return None
    if isinstance(v, list):
        return ", ".join(str(x) for x in v)
    return str(v)


def _current_control_set(hive) -> str:
    sel = _key(hive, "\\Select")
    if sel:
        cur = _values(sel).get("Current")
        if isinstance(cur, int) and cur > 0:
            return f"ControlSet{cur:03d}"
    return "ControlSet001"


# ----------------------------------------------------------------------- SYSTEM
_EMD_RE = re.compile(r"\}(?P<label>[^}]*)_(?P<serial>\d+)$")
_EMD_FALLBACK_RE = re.compile(r"_(?P<label>[^_#}]*)_(?P<serial>\d+)$")
_USBSTOR_RE = re.compile(r"Disk&Ven_(?P<vendor>[^&]*)&Prod_(?P<product>[^&]*)(?:&Rev_(?P<rev>.*))?", re.I)


def parse_system(path, ctx=None) -> ParseOutcome:
    out = ParseOutcome("registry.system", PARSER_VERSION)
    try:
        hive = _open(path)
    except Exception as exc:
        out.fail(f"not a readable registry hive: {exc}")
        return out
    ccs = _current_control_set(hive)

    cn = _key(hive, f"\\{ccs}\\Control\\ComputerName\\ComputerName")
    tz = _key(hive, f"\\{ccs}\\Control\\TimeZoneInformation")
    info = {"control_set": ccs}
    if cn:
        info["computer_name"] = _str(_values(cn).get("ComputerName"))
    if tz:
        tv = _values(tz)
        info["timezone"] = _str(tv.get("TimeZoneKeyName") or tv.get("StandardName"))
        bias = tv.get("Bias")
        if isinstance(bias, int):
            info["timezone_bias_minutes"] = struct.unpack("<i", struct.pack("<I", bias & 0xFFFFFFFF))[0]
    shutdown = _key(hive, f"\\{ccs}\\Control\\Windows")
    if shutdown:
        raw = _as_bytes(_values(shutdown).get("ShutdownTime"))
        if raw and len(raw) >= 8:
            info["last_shutdown"] = iso(filetime(struct.unpack("<Q", raw[:8])[0]))
    out.records.append(ArtifactRecord("SYSTEM_INFO", f"Computer {info.get('computer_name') or '?'} ({info.get('timezone') or 'unknown TZ'})", info))

    # USB mass-storage devices
    usbstor = _key(hive, f"\\{ccs}\\Enum\\USBSTOR")
    if usbstor is None:
        out.messages.append("No USBSTOR key: no USB mass-storage devices recorded in this hive")
    for dev_class in _subkeys(usbstor) if usbstor else []:
        m = _USBSTOR_RE.match(dev_class.name)
        for inst in _subkeys(dev_class):
            vals = _values(inst)
            serial = inst.name
            rec = {
                "device_class_id": dev_class.name,
                "vendor": (m.group("vendor") if m else "").replace("_", " ").strip(),
                "product": (m.group("product") if m else "").replace("_", " ").strip(),
                "revision": (m.group("rev") if m and m.group("rev") else ""),
                "serial": serial,
                "serial_is_os_generated": len(serial) > 1 and serial[1] == "&",
                "friendly_name": _str(vals.get("FriendlyName")),
                "key_last_write": iso(_last_write(inst)),
            }
            hints = []
            props = _key(hive, f"\\{ccs}\\Enum\\USBSTOR\\{dev_class.name}\\{serial}\\Properties\\{DEVPKEY_GUID}")
            for code, field_name, label in ((DEVPKEY_FIRST_INSTALL, "first_install", "USB first install"),
                                            (DEVPKEY_LAST_ARRIVAL, "last_arrival", "USB last connected"),
                                            (DEVPKEY_LAST_REMOVAL, "last_removal", "USB last removed")):
                sub = _key(hive, f"\\{ccs}\\Enum\\USBSTOR\\{dev_class.name}\\{serial}\\Properties\\{DEVPKEY_GUID}\\{code}") if props else None
                if sub is None:
                    continue
                raw = None
                for v in _values(sub).values():
                    raw = _as_bytes(v)
                    break
                if raw and len(raw) >= 8:
                    ts = filetime(struct.unpack("<Q", raw[:8])[0])
                    rec[field_name] = iso(ts)
                    if ts:
                        hints.append(TimelineHint(ts, label, "USB",
                                                  f"{label}: {rec['friendly_name'] or rec['product']} (serial {serial})",
                                                  str(struct.unpack('<Q', raw[:8])[0]), "FILETIME"))
            if not hints and _last_write(inst):
                hints.append(TimelineHint(_last_write(inst), "Key Last Write", "USB",
                                          f"USBSTOR device key last written: {rec['friendly_name'] or rec['product']} (serial {serial})"))
            out.records.append(ArtifactRecord(
                "USB_DEVICE", f"USB storage: {rec['friendly_name'] or rec['vendor'] + ' ' + rec['product']} — serial {serial}",
                rec, primary_ts=hints[0].ts if hints else None, timeline=hints,
                locator_extra={"key": f"{ccs}\\Enum\\USBSTOR\\{dev_class.name}\\{serial}"},
            ))

    # Mounted devices → drive letters
    md = _key(hive, "\\MountedDevices")
    for name, value in (_values(md).items() if md else []):
        raw = _as_bytes(value)
        if not raw or not name.startswith("\\DosDevices\\"):
            continue
        desc = raw.decode("utf-16-le", "ignore") if raw[:2] in (b"_\x00", b"\\\x00") else ""
        rec = {"mount_point": name.replace("\\DosDevices\\", ""), "raw_len": len(raw)}
        if desc:
            rec["device"] = desc.strip("\x00")
            sm = re.search(r"USBSTOR#[^#]+#([^#&]+)", desc, re.I)
            if sm:
                rec["usb_serial"] = sm.group(1)
        elif len(raw) == 12:
            rec["disk_signature"] = raw[:4].hex()
            rec["partition_offset"] = struct.unpack("<Q", raw[4:12])[0]
        out.records.append(ArtifactRecord("MOUNTED_DEVICE", f"{rec['mount_point']} → {rec.get('device', rec.get('disk_signature', 'GPT/other'))[:120]}", rec))

    # Services (persistence surface)
    services = _key(hive, f"\\{ccs}\\Services")
    for svc in _subkeys(services) if services else []:
        vals = _values(svc)
        image = _str(vals.get("ImagePath"))
        if not image:
            continue
        low = image.lower()
        unusual = any(t in low for t in ("\\users\\", "\\appdata\\", "\\temp\\", "\\programdata\\", "\\public\\"))
        if not unusual:
            continue
        out.records.append(ArtifactRecord(
            "SERVICE", f"Service {svc.name} runs from user-writable path: {image}",
            {"name": svc.name, "image_path": image, "start": vals.get("Start"), "display_name": _str(vals.get("DisplayName")),
             "key_last_write": iso(_last_write(svc)), "unusual_location": True},
            primary_ts=_last_write(svc),
            timeline=[TimelineHint(_last_write(svc), "Key Last Write", "PERSISTENCE", f"Service {svc.name} key last written ({image})")] if _last_write(svc) else [],
        ))
    return out


# --------------------------------------------------------------------- SOFTWARE
def _run_keys(hive, prefix: str, scope: str, out: ParseOutcome, user=None):
    for sub in ("Run", "RunOnce"):
        k = _key(hive, f"{prefix}\\Microsoft\\Windows\\CurrentVersion\\{sub}")
        if not k:
            continue
        lw = _last_write(k)
        for name, value in _values(k).items():
            cmd = _str(value) or ""
            low = cmd.lower()
            reasons = []
            if any(t in low for t in ("\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\")):
                reasons.append("executable in a user-writable location")
            if any(t in low for t in ("powershell", "-enc", "wscript", "cscript", "mshta", "rundll32", "regsvr32")):
                reasons.append("launches a script host / LOLBin")
            out.records.append(ArtifactRecord(
                "AUTORUN", f"{scope} {sub}: {name} = {cmd}",
                {"scope": scope, "key": sub, "name": name, "command": cmd, "key_last_write": iso(lw),
                 "notable": reasons},
                primary_ts=lw, user=user,
                timeline=[TimelineHint(lw, "Run Key Last Write", "PERSISTENCE",
                                       f"{scope} {sub} key last written (entry '{name}' → {cmd})")] if lw else [],
                locator_extra={"key": f"{prefix}\\Microsoft\\Windows\\CurrentVersion\\{sub}", "value": name},
            ))


def parse_software(path, ctx=None) -> ParseOutcome:
    out = ParseOutcome("registry.software", PARSER_VERSION)
    try:
        hive = _open(path)
    except Exception as exc:
        out.fail(f"not a readable registry hive: {exc}")
        return out
    cv = _key(hive, "\\Microsoft\\Windows NT\\CurrentVersion")
    if cv:
        v = _values(cv)
        install = v.get("InstallDate")
        info = {
            "product_name": _str(v.get("ProductName")), "display_version": _str(v.get("DisplayVersion")),
            "current_build": _str(v.get("CurrentBuild")), "edition": _str(v.get("EditionID")),
            "registered_owner": _str(v.get("RegisteredOwner")),
            "registered_organization": _str(v.get("RegisteredOrganization")),
            "install_date": iso(_unix(install)) if isinstance(install, int) else None,
        }
        out.records.append(ArtifactRecord("OS_INFO", f"{info['product_name']} build {info['current_build']}", info,
                                          primary_ts=_unix(install) if isinstance(install, int) else None))
    else:
        out.warn("Microsoft\\Windows NT\\CurrentVersion not present")

    profiles = _key(hive, "\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
    for p in _subkeys(profiles) if profiles else []:
        v = _values(p)
        img = _str(v.get("ProfileImagePath"))
        out.records.append(ArtifactRecord("USER_PROFILE", f"{p.name} → {img}",
                                          {"sid": p.name, "profile_path": img, "key_last_write": iso(_last_write(p))},
                                          user=(img or "").rsplit("\\", 1)[-1] or None))
    _run_keys(hive, "", "HKLM", out)

    # EMDMgmt (ReadyBoost) — records volume label + serial of attached volumes
    emd = _key(hive, "\\Microsoft\\Windows NT\\CurrentVersion\\EMDMgmt")
    for k in _subkeys(emd) if emd else []:
        # Format: <device path>#{class-guid}<LABEL>_<serial as decimal>; the label may be empty
        # and may itself contain underscores, so anchor on the closing brace.
        m = _EMD_RE.search(k.name) or _EMD_FALLBACK_RE.search(k.name)
        if not m:
            continue
        serial_dec = int(m.group("serial"))
        rec = {"key": k.name, "volume_label": m.group("label") or None,
               "volume_serial": f"{serial_dec:08X}"[:4] + "-" + f"{serial_dec:08X}"[4:],
               "volume_serial_decimal": serial_dec, "key_last_write": iso(_last_write(k))}
        um = re.search(r"USBSTOR#[^#]+#([^#&]+)", k.name, re.I)
        if um:
            rec["usb_serial"] = um.group(1)
        out.records.append(ArtifactRecord("USB_VOLUME", f"Volume '{rec['volume_label'] or ''}' serial {rec['volume_serial']}",
                                          rec, primary_ts=_last_write(k)))

    wpd = _key(hive, "\\Microsoft\\Windows Portable Devices\\Devices")
    for k in _subkeys(wpd) if wpd else []:
        name = _str(_values(k).get("FriendlyName"))
        um = re.search(r"USBSTOR#[^#]+#([^#&]+)", k.name, re.I)
        out.records.append(ArtifactRecord("PORTABLE_DEVICE", f"{name} ({k.name[:80]})",
                                          {"device_id": k.name, "friendly_name": name,
                                           "usb_serial": um.group(1) if um else None,
                                           "key_last_write": iso(_last_write(k))}, primary_ts=_last_write(k)))
    return out


def _unix(v):
    from ..timeutil import unix

    return unix(v)


# -------------------------------------------------------------------------- SAM
def parse_sam(path, ctx=None) -> ParseOutcome:
    out = ParseOutcome("registry.sam", PARSER_VERSION)
    try:
        hive = _open(path)
    except Exception as exc:
        out.fail(f"not a readable registry hive: {exc}")
        return out
    names = _key(hive, "\\SAM\\Domains\\Account\\Users\\Names")
    if not names:
        out.warn("SAM\\Domains\\Account\\Users\\Names not present")
        return out
    for k in _subkeys(names):
        lw = _last_write(k)
        out.records.append(ArtifactRecord("USER_ACCOUNT", f"Local account {k.name}",
                                          {"username": k.name, "names_key_last_write": iso(lw)},
                                          primary_ts=lw, user=k.name,
                                          timeline=[TimelineHint(lw, "Account Names Key Last Write", "LOGON",
                                                                 f"SAM account key for '{k.name}' last written (often account creation)")] if lw else []))
    return out


# ---------------------------------------------------------------------- NTUSER
def _userassist_entry(raw: bytes):
    if raw and len(raw) >= 68:  # Windows 7+
        run_count = struct.unpack_from("<I", raw, 4)[0]
        focus_count = struct.unpack_from("<I", raw, 8)[0]
        focus_ms = struct.unpack_from("<I", raw, 12)[0]
        last = filetime(struct.unpack_from("<Q", raw, 60)[0])
        return run_count, focus_count, focus_ms, last
    if raw and len(raw) == 16:  # XP
        run_count = struct.unpack_from("<I", raw, 4)[0]
        return max(0, run_count - 5), None, None, filetime(struct.unpack_from("<Q", raw, 8)[0])
    return None


def parse_ntuser(path, ctx=None) -> ParseOutcome:
    out = ParseOutcome("registry.ntuser", PARSER_VERSION)
    user = (ctx or {}).get("user")
    try:
        hive = _open(path)
    except Exception as exc:
        out.fail(f"not a readable registry hive: {exc}")
        return out
    base = "\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
    _run_keys(hive, "\\Software", "HKCU", out, user=user)

    ua = _key(hive, f"{base}\\UserAssist")
    for guid in _subkeys(ua) if ua else []:
        count = _key(hive, f"{base}\\UserAssist\\{guid.name}\\Count")
        for name, value in (_values(count).items() if count else []):
            decoded = codecs.decode(name, "rot13")
            parsed = _userassist_entry(_as_bytes(value))
            if not parsed:
                continue
            runs, focus, focus_ms, last = parsed
            if runs == 0 and not last:
                continue
            out.records.append(ArtifactRecord(
                "USERASSIST", f"{decoded} — run {runs}x",
                {"program": decoded, "run_count": runs, "focus_count": focus, "focus_time_ms": focus_ms,
                 "last_executed": iso(last), "category": USERASSIST_GUIDS.get(guid.name.upper(), guid.name)},
                primary_ts=last, user=user,
                timeline=[TimelineHint(last, "Last Executed (UserAssist)", "EXECUTION",
                                       f"{user or 'user'} executed {decoded} (run count {runs})")] if last else [],
            ))

    rd = _key(hive, f"{base}\\RecentDocs")
    if rd:
        lw = _last_write(rd)
        vals = _values(rd)
        order_raw = _as_bytes(vals.get("MRUListEx")) or b""
        order = [struct.unpack_from("<I", order_raw, i)[0] for i in range(0, len(order_raw) - 3, 4)]
        order = [o for o in order if o != 0xFFFFFFFF]
        for pos, idx in enumerate(order):
            raw = _as_bytes(vals.get(str(idx)))
            if not raw:
                continue
            name = raw.decode("utf-16-le", "ignore").split("\x00", 1)[0]
            ts = lw if pos == 0 else None
            out.records.append(ArtifactRecord(
                "RECENT_DOC", f"Recently opened: {name}" + (" (most recent)" if pos == 0 else ""),
                {"name": name, "mru_position": pos, "key_last_write": iso(lw)},
                primary_ts=ts, user=user,
                timeline=[TimelineHint(ts, "RecentDocs Last Write (MRU #0)", "FILE",
                                       f"{user or 'user'} opened {name}")] if ts else [],
            ))

    for sub, label in (("RunMRU", "Run dialog"), ("TypedPaths", "Explorer typed path")):
        k = _key(hive, f"{base}\\{sub}")
        for name, value in (_values(k).items() if k else []):
            if name in ("MRUList",):
                continue
            out.records.append(ArtifactRecord("TYPED_COMMAND", f"{label}: {_str(value)}",
                                              {"source": sub, "value": _str(value), "key_last_write": iso(_last_write(k))},
                                              user=user))

    mp2 = _key(hive, f"{base}\\MountPoints2")
    for k in _subkeys(mp2) if mp2 else []:
        lw = _last_write(k)
        out.records.append(ArtifactRecord(
            "MOUNTPOINT", f"User-mounted volume {k.name}",
            {"volume": k.name, "key_last_write": iso(lw)}, primary_ts=lw, user=user,
            timeline=[TimelineHint(lw, "MountPoints2 Last Write", "USB",
                                   f"Volume {k.name} mounted in {user or 'user'}'s session")] if lw and k.name.startswith("{") else [],
        ))
    if not out.records:
        out.status = "EMPTY"
    return out
