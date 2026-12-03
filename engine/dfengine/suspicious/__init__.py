"""Explainable suspicious-file analysis. Static only: nothing is ever executed.

The output is a list of checks. Each check states what was observed, why it
matters, and the evidence (offsets, strings, field values). The automated
assessment is capped at "SUSPICIOUS": only an analyst can confirm malware.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import asdict, dataclass, field

from .. import signatures

ANALYZER_VERSION = "1.0"
MAX_ANALYZE_BYTES = 64 * 1024 * 1024


@dataclass
class Check:
    id: str
    title: str
    severity: str  # info / low / medium / high
    explanation: str
    evidence: dict = field(default_factory=dict)


WEIGHTS = {"info": 0, "low": 10, "medium": 25, "high": 40}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


# ----------------------------------------------------------------- strings / IOCs
_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\\^`{|}]{4,256}", re.I)
IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|onion|co|me|cc|tk|su|pw|example|local|gov|edu|de|uk)\b", re.I)
EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b", re.I)
HASH_RE = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I)
REGKEY_RE = re.compile(r"(?:HKLM|HKCU|HKEY_[A-Z_]+|Software)\\[\\A-Za-z0-9 _.{}-]{6,}", re.I)
BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")

SUSPICIOUS_APIS = {
    "VirtualAllocEx": "allocates memory in another process (process injection)",
    "WriteProcessMemory": "writes into another process (process injection)",
    "CreateRemoteThread": "starts a thread in another process (process injection)",
    "NtUnmapViewOfSection": "process hollowing primitive",
    "SetWindowsHookExA": "installs a system-wide hook (keylogging)",
    "SetWindowsHookExW": "installs a system-wide hook (keylogging)",
    "GetAsyncKeyState": "polls keyboard state (keylogging)",
    "URLDownloadToFileA": "downloads a file from a URL",
    "URLDownloadToFileW": "downloads a file from a URL",
    "InternetOpenUrlA": "opens a URL over HTTP",
    "InternetOpenUrlW": "opens a URL over HTTP",
    "WinExec": "executes a command",
    "ShellExecuteA": "executes a program or command",
    "ShellExecuteW": "executes a program or command",
    "CryptEncrypt": "encrypts data (ransomware/exfiltration staging)",
    "IsDebuggerPresent": "anti-debugging",
    "RegSetValueExA": "writes registry values (persistence)",
    "RegSetValueExW": "writes registry values (persistence)",
    "AdjustTokenPrivileges": "privilege manipulation",
}
PACKER_SECTIONS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".petite", ".mpress1", ".mpress2", ".themida",
                   ".vmp0", ".vmp1", ".nsp0", ".nsp1", "pec2", ".packed"}
SUSPICIOUS_DIRS = ("/appdata/local/temp/", "/appdata/roaming/", "/users/public/", "/programdata/", "/windows/temp/",
                   "/$recycle.bin/", "/perflogs/", "/downloads/")


def extract_strings(data: bytes, limit: int = 20000) -> list[dict]:
    out = []
    for m in _ASCII.finditer(data):
        out.append({"offset": m.start(), "encoding": "ascii", "value": m.group().decode("ascii")})
        if len(out) >= limit:
            return out
    for m in _UTF16.finditer(data):
        out.append({"offset": m.start(), "encoding": "utf-16le", "value": m.group().decode("utf-16-le")})
        if len(out) >= limit:
            break
    return out


def extract_iocs(strings: list[dict]) -> dict:
    iocs = {"urls": {}, "ipv4": {}, "domains": {}, "emails": {}, "hashes": {}, "registry_keys": {}, "btc_addresses": {}}
    for s in strings:
        v = s["value"]
        for key, rx in (("urls", URL_RE), ("ipv4", IPV4_RE), ("emails", EMAIL_RE), ("hashes", HASH_RE),
                        ("registry_keys", REGKEY_RE), ("btc_addresses", BTC_RE)):
            for m in rx.finditer(v):
                iocs[key].setdefault(m.group(), s["offset"])
        for m in DOMAIN_RE.finditer(v):
            d = m.group().lower()
            if not any(d in u for u in iocs["urls"]):
                iocs["domains"].setdefault(d, s["offset"])
    # Drop version-number lookalikes such as 1.0.0.0
    iocs["ipv4"] = {ip: o for ip, o in iocs["ipv4"].items() if not ip.startswith("0.") and ip.count(".0") < 3}
    return {k: [{"value": val, "offset": off} for val, off in v.items()][:500] for k, v in iocs.items()}


# ----------------------------------------------------------------- PE
def analyze_pe(data: bytes) -> tuple[dict, list[Check]]:
    import datetime

    import pefile

    checks: list[Check] = []
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as exc:
        return {"error": str(exc)}, [Check("pe_malformed", "Malformed PE headers", "medium",
                                           "The file starts like a Windows executable but its headers do not parse. "
                                           "Malformed headers are sometimes used to break analysis tools.",
                                           {"error": str(exc)})]
    info: dict = {}
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    ts = fh.TimeDateStamp
    compile_dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc) if ts else None
    info.update({
        "machine": pefile.MACHINE_TYPE.get(fh.Machine, hex(fh.Machine)),
        "compile_time": compile_dt.isoformat() if compile_dt else None,
        "is_dll": bool(fh.Characteristics & 0x2000), "subsystem": pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, oh.Subsystem),
        "entry_point": hex(oh.AddressOfEntryPoint), "image_base": hex(oh.ImageBase),
        "imphash": pe.get_imphash() or None,
        "signed": bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size) if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4 else False,
    })
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin1")
        ent = s.get_entropy()
        sections.append({"name": name, "virtual_size": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData,
                         "entropy": round(ent, 3), "characteristics": hex(s.Characteristics),
                         "executable": bool(s.Characteristics & 0x20000000),
                         "writable": bool(s.Characteristics & 0x80000000)})
    info["sections"] = sections
    imports = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("latin1") if entry.dll else "?"
        imports[dll] = [i.name.decode("latin1") for i in entry.imports if i.name][:300]
    info["imports"] = imports
    try:
        vi = {}
        for fi in getattr(pe, "FileInfo", []) or []:
            for e in fi:
                for st in getattr(e, "StringTable", []):
                    for k, v in st.entries.items():
                        vi[k.decode("latin1")] = v.decode("latin1", "replace")
        info["version_info"] = vi
    except Exception:
        info["version_info"] = {}

    if not info["signed"]:
        checks.append(Check("pe_unsigned", "No Authenticode signature", "low",
                            "The executable carries no digital signature. Most legitimate commercial software is "
                            "signed; unsigned binaries are common in malware but also in in-house tools.", {}))
    packed = [s["name"] for s in sections if s["name"].lower() in PACKER_SECTIONS]
    if packed:
        checks.append(Check("pe_packer_sections", "Packer section names", "medium",
                            "Section names match well-known executable packers. Packing hides the real code from "
                            "static inspection.", {"sections": packed}))
    high = [s for s in sections if s["entropy"] >= 7.2 and s["raw_size"] > 1024]
    if high:
        checks.append(Check("pe_high_entropy", "High-entropy section(s)", "medium",
                            "Entropy close to 8 bits/byte indicates compressed or encrypted content — typical of "
                            "packed or embedded payloads.", {"sections": [{"name": s["name"], "entropy": s["entropy"]} for s in high]}))
    wx = [s["name"] for s in sections if s["executable"] and s["writable"]]
    if wx:
        checks.append(Check("pe_wx_section", "Writable + executable section", "medium",
                            "A section that is both writable and executable allows self-modifying code, common in "
                            "unpacking stubs and shellcode loaders.", {"sections": wx}))
    found_apis = {api: why for dll_apis in imports.values() for api in dll_apis
                  for a, why in SUSPICIOUS_APIS.items() if api == a}
    if found_apis:
        sev = "high" if {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"} <= set(found_apis) else "medium"
        checks.append(Check("pe_suspicious_imports", "Imports associated with malicious behaviour", sev,
                            "The import table references APIs frequently abused by malware. Legitimate software "
                            "also uses some of these; they are indicators, not proof.", {"apis": found_apis}))
    if compile_dt:
        now = datetime.datetime.now(datetime.timezone.utc)
        if compile_dt > now or compile_dt.year < 2000:
            checks.append(Check("pe_timestamp_anomaly", "Implausible compile timestamp", "low",
                                "The PE header compile time is in the future or before 2000, suggesting the "
                                "timestamp was forged (timestomping of the binary itself).",
                                {"compile_time": info["compile_time"]}))
    if not imports and not info["is_dll"]:
        checks.append(Check("pe_no_imports", "No import table", "low",
                            "Executables without imports usually resolve APIs dynamically at runtime, a technique "
                            "used to hide behaviour from static analysis.", {}))
    return info, checks


# ----------------------------------------------------------------- YARA
def compile_rules(sources: dict[str, str]):
    """Compile {namespace: source}. Raises yara.SyntaxError with a readable message."""
    import yara

    return yara.compile(sources=sources) if sources else None


def yara_scan(rules, data: bytes) -> list[dict]:
    if rules is None:
        return []
    out = []
    for m in rules.match(data=data, timeout=60):
        strings = []
        for s in m.strings[:20]:
            for inst in s.instances[:5]:
                strings.append({"identifier": s.identifier, "offset": inst.offset,
                                "data": bytes(inst.matched_data[:64]).hex()})
        out.append({"rule": m.rule, "namespace": m.namespace, "tags": list(m.tags), "meta": dict(m.meta),
                    "strings": strings})
    return out


# ----------------------------------------------------------------- driver
def analyze(name: str, path: str, data: bytes, rules=None, context: dict | None = None) -> dict:
    """Analyse one file's bytes. `path` is its path inside the evidence (for location checks)."""
    context = context or {}
    truncated = len(data) > MAX_ANALYZE_BYTES
    data = data[:MAX_ANALYZE_BYTES]
    checks: list[Check] = []
    sig = signatures.check(name, data[:4096])
    low_path = (path or "").lower()
    ext = sig.extension
    is_pe = sig.label == "Windows PE executable"

    if sig.mismatch:
        sev = "high" if is_pe and ext in signatures.BENIGN_LOOKING_EXTS else "medium"
        checks.append(Check("ext_mismatch", "File extension does not match content", sev,
                            "The bytes identify this file as a different type than its extension claims. Renaming "
                            "is a common way to hide executables or data being smuggled.",
                            {"extension": ext, "detected": sig.label, "note": sig.note}))
    base = name.lower()
    parts = base.split(".")
    if len(parts) >= 3 and parts[-1] in signatures.EXECUTABLE_EXTS | signatures.SCRIPT_EXTS and parts[-2] in signatures.BENIGN_LOOKING_EXTS:
        checks.append(Check("double_extension", "Double extension", "high",
                            "A name such as 'invoice.pdf.exe' relies on Windows hiding known extensions so the "
                            "user sees a harmless file type.", {"name": name}))
    if "‮" in name:
        checks.append(Check("rtlo", "Right-to-left override in file name", "high",
                            "The Unicode RTLO character reverses how the name is displayed, disguising the real "
                            "extension.", {"name": name}))
    if (is_pe or ext in signatures.EXECUTABLE_EXTS | signatures.SCRIPT_EXTS) and any(d in low_path for d in SUSPICIOUS_DIRS):
        where = next(d for d in SUSPICIOUS_DIRS if d in low_path)
        checks.append(Check("suspicious_location", "Executable content in a user-writable location", "medium",
                            "Programs normally live in Program Files or Windows. Executables or scripts in "
                            f"'{where}' are characteristic of droppers and persistence implants.",
                            {"path": path}))
    if context.get("persistence_refs"):
        checks.append(Check("persistence_reference", "Referenced by a persistence mechanism", "high",
                            "This file is the target of an autostart location (Run key, service, scheduled task "
                            "or Startup folder), so it would run automatically.",
                            {"references": context["persistence_refs"]}))
    if context.get("downloaded_from"):
        checks.append(Check("downloaded", "Downloaded from the Internet", "low",
                            "Browser download history records this file being downloaded.",
                            {"url": context["downloaded_from"]}))

    ent = entropy(data)
    pe_info = None
    if is_pe:
        pe_info, pe_checks = analyze_pe(data)
        checks.extend(pe_checks)
    elif ent > 7.5 and len(data) > 4096 and sig.label is None:
        checks.append(Check("high_entropy_unknown", "High-entropy data of unknown type", "low",
                            "The content looks encrypted or compressed but has no recognised format header.",
                            {"entropy": round(ent, 3)}))

    strings = extract_strings(data)
    iocs = extract_iocs(strings)
    if ext in signatures.SCRIPT_EXTS or (sig.label is None and ext in ("ps1", "vbs", "js", "bat", "cmd", "hta")):
        text = data.decode("utf-8", "replace").lower()
        tokens = [t for t in ("-encodedcommand", "-enc ", "frombase64string", "invoke-expression", "iex(", "downloadstring",
                              "net.webclient", "hidden", "bypass", "wscript.shell", "certutil -decode", "bitsadmin /transfer",
                              "add-mppreference", "vssadmin delete shadows", "schtasks /create", "reg add") if t in text]
        if tokens:
            checks.append(Check("script_tokens", "Script uses obfuscation/download/persistence constructs", "high" if len(tokens) >= 3 else "medium",
                                "The script contains constructs used to download, decode, hide or persist code.",
                                {"tokens": tokens}))
    if iocs["urls"] or iocs["ipv4"]:
        checks.append(Check("embedded_network_iocs", "Embedded network indicators", "low" if not is_pe else "medium",
                            "URLs or IP addresses are embedded in the content. In executables these often point to "
                            "download or command-and-control servers.",
                            {"urls": [u["value"] for u in iocs["urls"][:10]], "ipv4": [i["value"] for i in iocs["ipv4"][:10]]}))
    yara_matches = yara_scan(rules, data) if rules is not None else []
    for m in yara_matches:
        sev = str(m["meta"].get("severity", "medium")).lower()
        checks.append(Check(f"yara:{m['rule']}", f"YARA rule matched: {m['rule']}",
                            sev if sev in WEIGHTS else "medium",
                            str(m["meta"].get("description", "A YARA rule from the case rule set matched.")),
                            {"namespace": m["namespace"], "strings": m["strings"][:5]}))

    score = min(100, sum(WEIGHTS[c.severity] for c in checks))
    assessment = "NO_INDICATORS" if score == 0 else ("LOW_SUSPICION" if score < 40 else "SUSPICIOUS")
    return {
        "analyzer_version": ANALYZER_VERSION,
        "size_analyzed": len(data), "truncated": truncated,
        "signature": sig.label, "extension": ext, "entropy": round(ent, 3),
        "pe": pe_info, "checks": [asdict(c) for c in checks], "iocs": iocs,
        "yara_matches": yara_matches, "score": score, "assessment": assessment,
        "strings_sample": [s for s in strings if len(s["value"]) >= 8][:300],
        "disclaimer": "Automated static indicators only. An analyst must review before any file is described as malicious.",
    }
