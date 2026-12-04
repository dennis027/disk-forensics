"""Forensic processing stages. Each stage reads evidence read-only through the
engine and writes only to the database and the derived store.

Stage order (run_full_analysis): pre-hash → volumes → file systems → file
hashing/signatures → deleted recovery → carving → artifacts → suspicious →
timeline → post-hash.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from django.conf import settings
from django.db import transaction

from apps.evidence.models import EvidenceItem

from .models import (Artifact, ArtifactSource, FsEntry, RecoveredItem, RecoveryMethod, SuspiciousResult, TimelineEvent,
                     Volume, YaraRuleSet)
from .runtime import JobRunner

log = logging.getLogger(__name__)
BATCH = 2000
HASH_MAX_BYTES = 512 * 1024 * 1024
ARTIFACT_MAX_BYTES = 512 * 1024 * 1024
RECOVER_MAX_BYTES = 256 * 1024 * 1024


# ------------------------------------------------------------------ helpers
def open_source(ev: EvidenceItem):
    from dfengine.image import open_image

    return open_image(ev.segment_paths()[0], ev.fmt)


def derived_dir(ev: EvidenceItem, *parts) -> Path:
    d = settings.DERIVED_ROOT / str(ev.case_id) / str(ev.id)
    for p in parts:
        d = d / p
    d.mkdir(parents=True, exist_ok=True)
    return d


def write_derived(ev: EvidenceItem, sub: str, data_iter, ext: str) -> tuple[str, str, str, int]:
    """Stream bytes into the derived store under a content-addressed name.
    Returns (relative path, md5, sha256, size). The evidence path is never used."""
    tmp_dir = derived_dir(ev, "tmp")
    fd, tmp = tempfile.mkstemp(dir=tmp_dir)
    md5, sha = hashlib.md5(), hashlib.sha256()
    size = 0
    with os.fdopen(fd, "wb") as fh:
        for chunk in data_iter:
            fh.write(chunk)
            md5.update(chunk)
            sha.update(chunk)
            size += len(chunk)
    digest = sha.hexdigest()
    safe_ext = "".join(c for c in ext.lower() if c.isalnum())[:10] or "bin"
    final = derived_dir(ev, sub) / f"{digest}.{safe_ext}"
    if final.exists():
        os.unlink(tmp)
    else:
        os.replace(tmp, final)
        os.chmod(final, 0o440)
    return str(final.relative_to(settings.DERIVED_ROOT)), md5.hexdigest(), digest, size


def fs_for(source, vol: Volume):
    from dfengine.fs import FileSystem

    return FileSystem(source, vol.offset)


def _windows_to_fs_path(p: str) -> str | None:
    """'C:\\Users\\x\\a.exe' → '/Users/x/a.exe' (drive letter dropped)."""
    if not p:
        return None
    p = p.strip().strip('"')
    if len(p) > 2 and p[1] == ":":
        p = p[2:]
    p = p.split('" ', 1)[0].split(" /", 1)[0].split(" -", 1)[0]
    return p.replace("\\", "/")


# ------------------------------------------------------------------ 1. volumes
def stage_volumes(ev: EvidenceItem, runner: JobRunner):
    from dfengine.volumes import DELETED_CONTENT_SUPPORT, analyze_volumes

    runner.stage("Analysing partition table")
    with open_source(ev) as src:
        vs_type, vols = analyze_volumes(src)
    with transaction.atomic():
        Volume.objects.filter(evidence=ev).delete()
        for v in vols:
            Volume.objects.create(
                evidence=ev, index=v.index, slot=v.slot, vs_type=vs_type or "", start_sector=v.start_sector,
                length_sectors=v.length_sectors, sector_size=v.sector_size, description=v.description[:200],
                allocated=v.allocated, is_meta=v.is_meta, fs_type=v.fs_type or "", fs_label=v.fs_label or "",
                fs_serial=v.fs_serial or "", fs_block_size=v.fs_block_size, fs_block_count=v.fs_block_count,
                analysis_status=v.analysis_status, status_reason=v.status_reason,
                deleted_content_support=DELETED_CONTENT_SUPPORT.get(v.fs_type or "", "unknown" if v.fs_type else ""),
            )
    unsupported = [v for v in vols if v.analysis_status == "UNSUPPORTED" and v.allocated]
    for v in unsupported:
        runner.warn(f"Volume {v.index} ({v.description}): {v.status_reason}")
    return {"volume_system": vs_type, "volumes": len(vols), "file_systems": sum(1 for v in vols if v.fs_type)}


# ------------------------------------------------------------------ 2. file systems
def _anomalies(e) -> list[str]:
    out = []
    si, fn = e.times or {}, e.fn_times or {}
    if si.get("created") and fn.get("created"):
        delta = (fn["created"] - si["created"]).total_seconds()
        if delta > 1:
            out.append("SI_CREATED_BEFORE_FN_CREATED")
        si_vals = [t for t in si.values() if t]
        if si_vals and all(t.microsecond == 0 for t in si_vals) and any(t.microsecond for t in fn.values() if t):
            out.append("SI_ZERO_SUBSECONDS")
    if si.get("modified") and si.get("created") and si["modified"] < si["created"] and not e.deleted:
        out.append("MODIFIED_BEFORE_CREATED")
    return out


def _recoverability(e, free: list[tuple[int, int]], fsw, support: str) -> str:
    if not e.deleted or e.entry_type not in ("FILE", "UNKNOWN"):
        return ""
    if e.meta_allocated:
        return "OVERWRITTEN"  # metadata structure re-used by another file
    if e.resident:
        return "RESIDENT"
    if e.size and not e.runs:
        return "METADATA_ONLY"
    if not e.size:
        return "METADATA_ONLY"
    total = inside = 0
    for r in e.runs:
        if r.sparse:
            continue
        s = fsw.block_to_image_offset(r.addr)
        end = s + r.length * fsw.block_size
        total += end - s
        for fs_, fe in free:
            lo, hi = max(s, fs_), min(end, fe)
            if hi > lo:
                inside += hi - lo
    if total == 0:
        return "METADATA_ONLY"
    if support == "metadata":
        return "METADATA_ONLY"
    if inside >= total:
        return "RECOVERABLE"
    return "PARTIALLY_OVERWRITTEN" if inside else "OVERWRITTEN"


def stage_filesystems(ev: EvidenceItem, runner: JobRunner):
    from dfengine.fs.unalloc import unallocated_ranges
    from dfengine.signatures import extension_of

    totals = {"entries": 0, "deleted": 0}
    FsEntry.objects.filter(evidence=ev).delete()
    with open_source(ev) as src:
        for vol in Volume.objects.filter(evidence=ev).exclude(fs_type="").order_by("index"):
            runner.stage(f"Enumerating {vol.fs_type} volume {vol.index}", unit="entries")
            try:
                fsw = fs_for(src, vol)
                entries = list(fsw.walk(progress=lambda n: runner.progress(n)))
                method, free = unallocated_ranges(fsw, entries)
            except Exception as exc:
                vol.analysis_status, vol.status_reason = "ERROR", f"File-system walk failed: {exc}"
                vol.save()
                runner.warn(vol.status_reason)
                continue
            dfile = derived_dir(ev, "volumes") / f"unalloc_{vol.index}.json"
            dfile.write_text(json.dumps({"method": method, "ranges": free}))
            rows, deleted = [], 0
            for e in entries:
                anomalies = _anomalies(e) if fsw.is_ntfs else []
                first = fsw.block_to_image_offset(e.runs[0].addr) if e.runs and not e.runs[0].sparse else None
                rows.append(FsEntry(
                    case_id=ev.case_id, evidence=ev, volume=vol, meta_addr=e.meta_addr, meta_seq=e.meta_seq,
                    parent_meta_addr=e.parent_meta_addr, name=e.name[:1024], path=e.path,
                    parent_path=e.path.rsplit("/", 1)[0] or "/" if e.path != "/" else "", extension=extension_of(e.name)[:40],
                    entry_type=e.entry_type, size=e.size, allocated=not e.deleted, deleted=e.deleted, orphan=e.orphan,
                    hidden=e.hidden, system=e.system, resident=e.resident, file_attributes=e.file_attributes,
                    mode=e.mode, uid=e.uid, gid=e.gid,
                    created=e.times.get("created"), modified=e.times.get("modified"),
                    changed=e.times.get("changed"), accessed=e.times.get("accessed"),
                    fn_created=e.fn_times.get("created"), fn_modified=e.fn_times.get("modified"),
                    fn_changed=e.fn_times.get("changed"), fn_accessed=e.fn_times.get("accessed"),
                    local_time=e.local_time_fs,
                    streams=[{"name": s.name, "size": s.size, "resident": s.resident} for s in e.streams],
                    runs=[[r.addr, r.length, r.sparse] for r in e.runs[:64]], first_offset=first,
                    recoverability=_recoverability(e, free, fsw, vol.deleted_content_support),
                    anomalies=anomalies,
                ))
                deleted += e.deleted
                if len(rows) >= BATCH:
                    FsEntry.objects.bulk_create(rows)
                    rows = []
            FsEntry.objects.bulk_create(rows)
            vol.entry_count, vol.deleted_count = len(entries), deleted
            vol.unallocated_bytes = sum(e - s for s, e in free)
            vol.unallocated_method = method
            vol.save()
            totals["entries"] += len(entries)
            totals["deleted"] += deleted
    return totals


# ------------------------------------------------------------------ 3. hashing / signatures
def stage_file_hashes(ev: EvidenceItem, runner: JobRunner):
    from dfengine.signatures import check

    qs = FsEntry.objects.filter(evidence=ev, entry_type="FILE", allocated=True).exclude(name__startswith="$")
    total = qs.count()
    runner.stage("Hashing files and checking signatures", total=total, unit="files")
    vols = {v.id: v for v in Volume.objects.filter(evidence=ev)}
    fss = {}
    done = mism = 0
    with open_source(ev) as src:
        batch = []
        for fe in qs.iterator(chunk_size=500):
            fsw = fss.get(fe.volume_id) or fss.setdefault(fe.volume_id, fs_for(src, vols[fe.volume_id]))
            md5, sha1, sha = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
            head = b""
            try:
                if fe.size <= HASH_MAX_BYTES:
                    for chunk in fsw.iter_content(fe.meta_addr):
                        if len(head) < 4096:
                            head += chunk[:4096 - len(head)]
                        md5.update(chunk)
                        sha1.update(chunk)
                        sha.update(chunk)
                    fe.md5, fe.sha1, fe.sha256 = md5.hexdigest(), sha1.hexdigest(), sha.hexdigest()
                else:
                    head = fsw.read_range(fe.meta_addr, 0, 4096)
                sig = check(fe.name, head)
                fe.signature = (sig.label or "")[:80]
                fe.ext_mismatch = sig.mismatch
                mism += sig.mismatch
            except Exception as exc:
                fe.anomalies = list(fe.anomalies) + [f"READ_ERROR: {exc}"[:200]]
            batch.append(fe)
            done += 1
            if len(batch) >= 500:
                FsEntry.objects.bulk_update(batch, ["md5", "sha1", "sha256", "signature", "ext_mismatch", "anomalies"])
                batch = []
            runner.progress(done)
        FsEntry.objects.bulk_update(batch, ["md5", "sha1", "sha256", "signature", "ext_mismatch", "anomalies"])
    return {"files_hashed": done, "extension_mismatches": mism}


# ------------------------------------------------------------------ 4. deleted recovery
def stage_recover_deleted(ev: EvidenceItem, runner: JobRunner):
    from dfengine.signatures import check

    RecoveredItem.objects.filter(evidence=ev, method=RecoveryMethod.FS_DELETED).delete()
    qs = FsEntry.objects.filter(evidence=ev, deleted=True, entry_type__in=["FILE", "UNKNOWN"],
                                recoverability__in=["RECOVERABLE", "PARTIALLY_OVERWRITTEN", "RESIDENT"])
    total = qs.count()
    runner.stage("Recovering deleted files", total=total, unit="files")
    vols = {v.id: v for v in Volume.objects.filter(evidence=ev)}
    out = []
    with open_source(ev) as src:
        fss = {}
        for i, fe in enumerate(qs.iterator(), 1):
            fsw = fss.get(fe.volume_id) or fss.setdefault(fe.volume_id, fs_for(src, vols[fe.volume_id]))
            reasons = []
            if fe.size > RECOVER_MAX_BYTES:
                runner.warn(f"{fe.path}: {fe.size} bytes exceeds recovery size limit; not exported")
                continue
            try:
                head = fsw.read_range(fe.meta_addr, 0, 4096)
                rel, md5, sha, size = write_derived(ev, "recovered", fsw.iter_content(fe.meta_addr), fe.extension)
            except Exception as exc:
                runner.warn(f"{fe.path}: read failed ({exc})")
                continue
            sig = check(fe.name, head)
            vol = vols[fe.volume_id]
            if fe.recoverability == "PARTIALLY_OVERWRITTEN":
                reasons.append("some clusters are now allocated to other files; content may be mixed")
            if vol.deleted_content_support == "partial":
                reasons.append(f"{vol.fs_type}: cluster chain is cleared on delete — contiguous allocation assumed")
            if sig.label is None and size:
                reasons.append("content has no recognised signature")
            if sig.mismatch:
                reasons.append(sig.note)
            confidence = "HIGH"
            if fe.recoverability == "PARTIALLY_OVERWRITTEN" or (sig.label is None and fe.extension in ("jpg", "png", "pdf", "docx", "xlsx", "zip", "exe")):
                confidence = "LOW"
            elif vol.deleted_content_support == "partial":
                confidence = "MEDIUM" if sig.label else "LOW"
            validation = "UNKNOWN"
            if sig.label:
                from dfengine.carving import validate

                try:
                    with open(settings.DERIVED_ROOT / rel, "rb") as fh:
                        data = fh.read(64 * 1024 * 1024)
                    validation, vreasons, _ = validate(sig.label if sig.label != "ZIP archive" else "ZIP archive", data)
                    reasons += vreasons
                    if validation == "CORRUPT":
                        confidence = "LOW"
                except Exception:
                    pass
            out.append(RecoveredItem(
                case_id=ev.case_id, evidence=ev, volume=vol, method=RecoveryMethod.FS_DELETED, fs_entry=fe, name=fe.name,
                original_path=fe.path, image_offset=fe.first_offset, length=size, file_type=sig.label or "",
                extension=fe.extension, complete=fe.recoverability in ("RECOVERABLE", "RESIDENT"),
                validation=validation, confidence=confidence, reasons=reasons, md5=md5, sha256=sha,
                header_hex=head[:16].hex(), derived_path=rel, job=runner.job))
            runner.progress(i)
    RecoveredItem.objects.bulk_create(out)
    metadata_only = FsEntry.objects.filter(evidence=ev, deleted=True, recoverability__in=["METADATA_ONLY", "OVERWRITTEN"]).count()
    return {"recovered": len(out), "metadata_only_or_overwritten": metadata_only}


# ------------------------------------------------------------------ 5. carving
def stage_carve(ev: EvidenceItem, runner: JobRunner):
    from dfengine.carving import carve_range

    RecoveredItem.objects.filter(evidence=ev, method=RecoveryMethod.CARVED).delete()
    regions = []
    for vol in Volume.objects.filter(evidence=ev).order_by("index"):
        if vol.fs_type:
            f = derived_dir(ev, "volumes") / f"unalloc_{vol.index}.json"
            if f.exists():
                for s, e in json.loads(f.read_text())["ranges"]:
                    regions.append((vol, s, e))
        elif not vol.allocated and not vol.is_meta:
            regions.append((vol, vol.offset, vol.offset + vol.length_sectors * vol.sector_size))
    total = sum(e - s for _, s, e in regions)
    runner.stage("Carving unallocated space", total=total, unit="bytes")
    known_hashes = set(RecoveredItem.objects.filter(evidence=ev).values_list("sha256", flat=True))
    out, done = [], 0
    with open_source(ev) as src:
        for vol, s, e in regions:
            for hit in carve_range(src.read, s, e):
                data = src.read(hit.image_offset, hit.length)
                rel, md5, sha, size = write_derived(ev, "carved", [data], hit.extension)
                reasons = list(hit.reasons)
                if sha in known_hashes:
                    reasons.append("identical to a file already recovered from file-system metadata")
                out.append(RecoveredItem(
                    case_id=ev.case_id, evidence=ev, volume=vol, method=RecoveryMethod.CARVED,
                    name=f"carved_{hit.image_offset:012x}.{hit.extension}", image_offset=hit.image_offset, length=size,
                    file_type=hit.file_type, extension=hit.extension, complete=hit.complete, validation=hit.validation,
                    confidence=hit.confidence, reasons=reasons, md5=md5, sha256=sha, header_hex=hit.header_hex,
                    derived_path=rel, job=runner.job))
            done += e - s
            runner.progress(done)
    RecoveredItem.objects.bulk_create(out)
    return {"carved": len(out), "bytes_scanned": total, "regions": len(regions)}


# ------------------------------------------------------------------ 6. artifacts
def stage_artifacts(ev: EvidenceItem, runner: JobRunner):
    from dfengine.artifacts import PATH_PARSERS, get_parser, match_rule, user_from_path

    ArtifactSource.objects.filter(evidence=ev).delete()
    TimelineEvent.objects.filter(evidence=ev, source_type="ARTIFACT").delete()
    candidates = []
    for fe in FsEntry.objects.filter(evidence=ev, entry_type="FILE").exclude(size=0).only(
            "id", "path", "name", "volume_id", "meta_addr", "size", "deleted", "recoverability", "modified", "sha256").iterator():
        m = match_rule(fe.path)
        if not m:
            continue
        if fe.deleted and fe.recoverability not in ("RECOVERABLE", "RESIDENT"):
            continue
        candidates.append((fe, m))
    runner.stage("Extracting OS and application artifacts", total=len(candidates), unit="files")
    vols = {v.id: v for v in Volume.objects.filter(evidence=ev)}
    stats = {"sources": 0, "artifacts": 0, "failed": 0}
    scratch_root = settings.SCRATCH_ROOT
    scratch_root.mkdir(parents=True, exist_ok=True)
    with open_source(ev) as src:
        fss = {}
        for i, (fe, (rule, parser_key)) in enumerate(candidates, 1):
            runner.progress(i)
            fsw = fss.get(fe.volume_id) or fss.setdefault(fe.volume_id, fs_for(src, vols[fe.volume_id]))
            ctx = {"path": fe.path, "name": fe.name, "user": user_from_path(fe.path), "modified": fe.modified,
                   "lnk_modified": fe.modified}
            if fe.size > ARTIFACT_MAX_BYTES:
                runner.warn(f"{fe.path}: too large to parse ({fe.size} bytes)")
                continue
            parser = get_parser(parser_key)
            tmpdir = Path(tempfile.mkdtemp(dir=scratch_root))
            try:
                if parser_key in PATH_PARSERS:
                    local = tmpdir / "artifact"
                    with open(local, "wb") as fh:
                        for chunk in fsw.iter_content(fe.meta_addr):
                            fh.write(chunk)
                    # Copy SQLite companions so the scratch copy reflects un-checkpointed data
                    if parser_key in ("chromium_history", "firefox_history"):
                        for sfe in FsEntry.objects.filter(volume_id=fe.volume_id, parent_path=fe.path.rsplit("/", 1)[0],
                                                          name__in=[fe.name + "-wal", fe.name + "-journal"], deleted=False):
                            with open(str(local) + sfe.name[len(fe.name):], "wb") as fh:
                                for chunk in fsw.iter_content(sfe.meta_addr):
                                    fh.write(chunk)
                    outcome = parser(local, ctx)
                else:
                    outcome = parser(fsw.read_content(fe.meta_addr, ARTIFACT_MAX_BYTES), ctx)
            except Exception as exc:
                from dfengine.artifacts import ParseOutcome

                outcome = ParseOutcome(parser_key, "?", status="FAILED", messages=[f"parser crashed: {type(exc).__name__}: {exc}"])
            finally:
                shutil.rmtree(tmpdir, ignore_errors=True)
            if outcome.status == "EMPTY" and parser_key in ("exif", "pdf_meta", "ooxml_meta", "ole_meta", "zip_listing", "startup_item"):
                continue
            source = ArtifactSource.objects.create(
                case_id=ev.case_id, evidence=ev, fs_entry_id=fe.id, path=fe.path, rule=rule, parser=outcome.parser,
                parser_version=outcome.parser_version, status=outcome.status, messages=outcome.messages[:50],
                record_count=len(outcome.records), source_sha256=fe.sha256, deleted_source=fe.deleted)
            stats["sources"] += 1
            stats["failed"] += outcome.status == "FAILED"
            _persist_records(ev, source, fe, outcome.records)
            stats["artifacts"] += len(outcome.records)
    _correlate_recycle_bin(ev)
    return stats


def _persist_records(ev, source, fe, records):
    arts = []
    for r in records:
        arts.append(Artifact(case_id=ev.case_id, evidence=ev, source=source, fs_entry_id=fe.id, artifact_type=r.artifact_type,
                             summary=r.summary[:2000], primary_ts=r.primary_ts, user=(r.user or "")[:200],
                             data=json.loads(json.dumps(r.data, default=str)),
                             locator={"path": fe.path, "evidence": ev.evidence_number, **r.locator_extra}))
    Artifact.objects.bulk_create(arts, batch_size=1000)
    events = []
    for art, r in zip(arts, records):
        for h in r.timeline:
            events.append(TimelineEvent(case_id=ev.case_id, evidence=ev, ts=h.ts, ts_original=str(h.ts_original)[:80],
                                        ts_source_format=h.ts_source_format[:30], ts_kind=h.ts_kind[:80], category=h.category,
                                        description=h.description[:2000], source_type="ARTIFACT", artifact=art,
                                        fs_entry_id=fe.id, user=(r.user or "")[:200],
                                        confidence="MEDIUM" if "zone unknown" in h.ts_kind or "Last Write" in h.ts_kind else "HIGH",
                                        caveats=(["Registry key last-write time reflects the last change to any value in the key, "
                                                  "not necessarily this entry"] if "Last Write" in h.ts_kind else [])))
    TimelineEvent.objects.bulk_create(events, batch_size=1000)


def _correlate_recycle_bin(ev):
    for art in Artifact.objects.filter(evidence=ev, artifact_type="RECYCLE_BIN"):
        r_name = art.data.get("r_file")
        if not r_name or not art.fs_entry_id:
            continue
        i_entry = FsEntry.objects.get(pk=art.fs_entry_id)
        r = FsEntry.objects.filter(volume_id=i_entry.volume_id, parent_path=i_entry.parent_path, name__iexact=r_name).first()
        art.data["r_present"] = bool(r)
        art.data["r_entry_id"] = r.id if r else None
        art.data["r_sha256"] = r.sha256 if r else None
        art.save(update_fields=["data"])


# ------------------------------------------------------------------ 7. suspicious files
DEFAULT_RULES_DIR = Path(__file__).parent / "yara"


def compiled_yara():
    from dfengine.suspicious import compile_rules

    sources = {f"rs_{r.id.hex[:8]}": r.source for r in YaraRuleSet.objects.filter(enabled=True)}
    try:
        return compile_rules(sources), list(YaraRuleSet.objects.filter(enabled=True).values_list("name", "version"))
    except Exception as exc:
        log.error("YARA compile failed: %s", exc)
        return None, []


def stage_suspicious(ev: EvidenceItem, runner: JobRunner):
    from dfengine.signatures import EXECUTABLE_EXTS, SCRIPT_EXTS
    from dfengine.suspicious import SUSPICIOUS_DIRS, analyze

    SuspiciousResult.objects.filter(evidence=ev).delete()
    persistence, downloads = {}, {}
    for a in Artifact.objects.filter(case_id=ev.case_id, artifact_type__in=["AUTORUN", "SERVICE", "SCHEDULED_TASK", "STARTUP_ITEM", "WEB_DOWNLOAD"]):
        cmds = []
        if a.artifact_type == "AUTORUN":
            cmds = [a.data.get("command")]
        elif a.artifact_type == "SERVICE":
            cmds = [a.data.get("image_path")]
        elif a.artifact_type == "SCHEDULED_TASK":
            cmds = [x.get("command") for x in a.data.get("actions", [])]
        elif a.artifact_type == "STARTUP_ITEM":
            cmds = [((a.data.get("shortcut") or {}).get("local_path"))]
        elif a.artifact_type == "WEB_DOWNLOAD":
            p = _windows_to_fs_path(a.data.get("target_path") or "")
            if p:
                downloads[p.lower()] = a.data.get("url")
            continue
        for c in cmds:
            p = _windows_to_fs_path(c or "")
            if p:
                persistence.setdefault(p.lower(), []).append(f"{a.artifact_type}: {a.summary[:200]}")
    cands = []
    for fe in FsEntry.objects.filter(evidence=ev, entry_type="FILE").exclude(size=0).iterator():
        low = fe.path.lower()
        if low.startswith("/windows/") and not fe.ext_mismatch and low not in persistence:
            continue
        is_exec = fe.signature == "Windows PE executable" or fe.extension in EXECUTABLE_EXTS | SCRIPT_EXTS
        if (is_exec or fe.ext_mismatch or low in persistence or low in downloads
                or (fe.extension in ("exe", "dll", "ps1", "bat", "vbs", "js") and any(d in low for d in SUSPICIOUS_DIRS))):
            if fe.deleted and fe.recoverability not in ("RECOVERABLE", "RESIDENT"):
                continue
            cands.append(fe)
    rec_cands = list(RecoveredItem.objects.filter(evidence=ev, method=RecoveryMethod.CARVED, file_type__icontains="executable"))
    runner.stage("Analysing executables, scripts and anomalous files", total=len(cands) + len(rec_cands), unit="files")
    rules, rule_versions = compiled_yara()
    vols = {v.id: v for v in Volume.objects.filter(evidence=ev)}
    results, done = [], 0
    with open_source(ev) as src:
        fss = {}
        for fe in cands:
            fsw = fss.get(fe.volume_id) or fss.setdefault(fe.volume_id, fs_for(src, vols[fe.volume_id]))
            data = fsw.read_content(fe.meta_addr, 64 * 1024 * 1024)
            ctx = {"persistence_refs": persistence.get(fe.path.lower()), "downloaded_from": downloads.get(fe.path.lower())}
            res = analyze(fe.name, fe.path, data, rules, ctx)
            res["yara_rule_sets"] = rule_versions
            if fe.deleted:
                res["checks"].append({"id": "deleted", "title": "File was deleted", "severity": "info",
                                      "explanation": "Recovered from a deleted file-system entry.", "evidence": {}})
            if "SI_CREATED_BEFORE_FN_CREATED" in fe.anomalies:
                res["checks"].append({"id": "timestomp", "title": "Possible timestomping ($SI earlier than $FN)", "severity": "high",
                                      "explanation": "The $STANDARD_INFORMATION creation time (editable through the Windows API) "
                                                     "is earlier than the $FILE_NAME creation time (maintained by the kernel). "
                                                     "This pattern is typical of anti-forensic timestamp manipulation.",
                                      "evidence": {"si_created": str(fe.created), "fn_created": str(fe.fn_created),
                                                   "anomalies": fe.anomalies}})
                res["score"] = min(100, res["score"] + 40)
                res["assessment"] = "SUSPICIOUS" if res["score"] >= 40 else res["assessment"]
            results.append(SuspiciousResult(case_id=ev.case_id, evidence=ev, fs_entry=fe, path=fe.path, sha256=fe.sha256,
                                            score=res["score"], assessment=res["assessment"], result=res))
            done += 1
            runner.progress(done)
        for ri in rec_cands:
            with open(settings.DERIVED_ROOT / ri.derived_path, "rb") as fh:
                data = fh.read(64 * 1024 * 1024)
            res = analyze(ri.name, "", data, rules, {})
            results.append(SuspiciousResult(case_id=ev.case_id, evidence=ev, recovered=ri, path=f"[carved @ {ri.image_offset}]",
                                            sha256=ri.sha256, score=res["score"], assessment=res["assessment"], result=res))
            done += 1
            runner.progress(done)
    SuspiciousResult.objects.bulk_create(results)
    return {"analysed": len(results), "suspicious": sum(1 for r in results if r.assessment == "SUSPICIOUS")}


# ------------------------------------------------------------------ 8. timeline
FS_KINDS = (("created", "$SI Created" , "Created"), ("modified", "$SI Modified", "Modified"),
            ("accessed", "$SI Accessed", "Accessed"), ("changed", "$SI MFT Changed", "Metadata changed"))


def _localize(dt: datetime, tzname: str) -> datetime:
    """TSK interprets FAT local timestamps as UTC; re-anchor them in the case's source timezone."""
    try:
        return dt.replace(tzinfo=None).replace(tzinfo=ZoneInfo(tzname)).astimezone(timezone.utc)
    except Exception:
        return dt


def stage_timeline(ev: EvidenceItem, runner: JobRunner):
    TimelineEvent.objects.filter(evidence=ev, source_type__in=["FILESYSTEM", "RECOVERY"]).delete()
    tzname = ev.case.source_timezone or "UTC"
    qs = FsEntry.objects.filter(evidence=ev).exclude(entry_type__in=["VIRTUAL", "VIRTUAL_DIR"]).exclude(name__startswith="$")
    total = qs.count()
    runner.stage("Building file-system timeline", total=total, unit="entries")
    events, n = [], 0
    for fe in qs.iterator(chunk_size=2000):
        n += 1
        is_ntfs = fe.fn_created is not None
        for field, ntfs_label, generic in FS_KINDS:
            ts = getattr(fe, field)
            if not ts:
                continue
            caveats, conf = [], "HIGH"
            original = ts.isoformat()
            if fe.local_time:
                ts = _localize(ts, tzname)
                caveats.append(f"FAT stores local time; interpreted in case source timezone {tzname}")
                conf = "MEDIUM"
            if fe.deleted:
                caveats.append("entry is deleted; timestamps are from residual metadata")
            if fe.anomalies:
                caveats.append("timestamp anomalies: " + ", ".join(fe.anomalies))
                conf = "LOW"
            label = ntfs_label if is_ntfs else generic
            events.append(TimelineEvent(
                case_id=ev.case_id, evidence=ev, ts=ts, ts_original=original, ts_source_format="FS",
                ts_kind=label, category="FILE",
                description=f"{label}: {fe.path}" + (" (deleted)" if fe.deleted else ""), source_type="FILESYSTEM",
                fs_entry=fe, confidence=conf, caveats=caveats))
        if is_ntfs and fe.anomalies:
            for field, label in (("fn_created", "$FN Created"), ("fn_modified", "$FN Modified")):
                ts = getattr(fe, field)
                if ts:
                    events.append(TimelineEvent(case_id=ev.case_id, evidence=ev, ts=ts, ts_original=ts.isoformat(),
                                                ts_source_format="FS", ts_kind=label, category="FILE",
                                                description=f"{label}: {fe.path} (kernel-maintained; differs from $SI)",
                                                source_type="FILESYSTEM", fs_entry=fe, confidence="HIGH"))
        if len(events) >= 5000:
            TimelineEvent.objects.bulk_create(events)
            events = []
        runner.progress(n)
    TimelineEvent.objects.bulk_create(events)
    return {"timeline_events": TimelineEvent.objects.filter(evidence=ev).count()}
