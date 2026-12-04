"""Celery tasks for the forensic worker (queue 'forensic', evidence mounted read-only)."""

import logging

from celery import shared_task

from apps.audit.service import record
from apps.evidence import custody
from apps.evidence.models import CustodyAction, EvidenceItem, HashPhase

from . import pipeline
from .models import FsEntry, ProcessingJob, SearchHit, SearchJob, Volume
from .runtime import JobRunner

log = logging.getLogger(__name__)

STAGES = [
    ("VOLUMES", "Partition analysis", pipeline.stage_volumes),
    ("FILESYSTEMS", "File-system enumeration", pipeline.stage_filesystems),
    ("FILE_HASHES", "File hashing & signature analysis", pipeline.stage_file_hashes),
    ("RECOVER_DELETED", "Deleted-file recovery", pipeline.stage_recover_deleted),
    ("CARVE", "File carving", pipeline.stage_carve),
    ("ARTIFACTS", "Artifact extraction", pipeline.stage_artifacts),
    ("SUSPICIOUS", "Suspicious-file analysis", pipeline.stage_suspicious),
    ("TIMELINE", "Timeline reconstruction", pipeline.stage_timeline),
]
STAGE_FUNCS = {k: f for k, _, f in STAGES}


def _user(uid):
    from apps.accounts.models import User

    return User.objects.filter(pk=uid).first()


@shared_task(bind=True, acks_late=True)
def run_full_analysis(self, evidence_id, job_id, user_id=None, skip=()):
    from apps.evidence.tasks import verify_media

    ev = EvidenceItem.objects.select_related("case").get(pk=evidence_id)
    parent = JobRunner(ProcessingJob.objects.get(pk=job_id))
    parent.job.celery_task_id = self.request.id or ""
    user = _user(user_id)
    steps = [("PRE_HASH", "Pre-analysis integrity verification")] + [(k, label) for k, label, _ in STAGES] + \
            [("POST_HASH", "Post-analysis integrity verification")]
    steps = [s for s in steps if s[0] not in skip]
    parent.start("Full analysis", total=len(steps), unit="stages")
    ev.analysis_status = "RUNNING"
    ev.save(update_fields=["analysis_status"])
    custody.add_event(ev, CustodyAction.ANALYSED, user, purpose="Automated forensic analysis (read-only)",
                      notes="Stages: " + ", ".join(label for _, label in steps))
    results = {}
    try:
        for i, (key, label) in enumerate(steps):
            parent.job.stage = label
            parent.progress(i)
            child = JobRunner.create(ev.case, ev, key, user, parent=parent.job)
            child.start(label)
            try:
                if key in ("PRE_HASH", "POST_HASH"):
                    rec = verify_media(ev, HashPhase.PRE_ANALYSIS if key == "PRE_HASH" else HashPhase.POST_ANALYSIS, child, user)
                    res = {"sha256": rec.sha256, "matches_ingest": rec.matches_reference}
                    if rec.matches_reference is False:
                        raise RuntimeError("Evidence hash does not match the ingest baseline — analysis halted")
                else:
                    res = STAGE_FUNCS[key](ev, child)
                child.finish(res)
                results[key] = res
                for w in child.job.warnings:
                    parent.job.warnings.append(f"{label}: {w}")
            except Exception as exc:
                child.fail(exc)
                if key == "PRE_HASH" or "halted" in str(exc):
                    raise
                parent.warn(f"{label} failed: {exc}")
        parent.progress(len(steps))
        parent.finish(results)
        ev.analysis_status = "COMPLETE" if not parent.job.warnings else "COMPLETE_WITH_WARNINGS"
        ev.save(update_fields=["analysis_status"])
        record(user, "analysis.completed", obj=ev, details={"results": results})
    except Exception as exc:
        ev.analysis_status = "FAILED"
        ev.save(update_fields=["analysis_status"])
        parent.fail(exc)
        record(user, "analysis.failed", obj=ev, details={"error": str(exc)})
        raise
    return results


@shared_task(bind=True, acks_late=True)
def run_stage(self, evidence_id, stage, job_id, user_id=None):
    ev = EvidenceItem.objects.select_related("case").get(pk=evidence_id)
    runner = JobRunner(ProcessingJob.objects.get(pk=job_id))
    runner.start(stage)
    try:
        res = STAGE_FUNCS[stage](ev, runner)
        runner.finish(res)
        record(_user(user_id), "analysis.stage", obj=ev, details={"stage": stage, "result": res})
    except Exception as exc:
        runner.fail(exc)
        raise


def _region_for(ev, offset):
    """Classify an image offset: which volume / file owns it, allocated or not."""
    import json

    vol = None
    for v in Volume.objects.filter(evidence=ev):
        if v.offset <= offset < v.offset + v.length_sectors * v.sector_size and (v.fs_type or not v.allocated):
            vol = v
            if v.fs_type:
                break
    if vol is None:
        return None, None, "UNPARTITIONED"
    if not vol.fs_type:
        return vol, None, "UNPARTITIONED" if not vol.allocated else "UNKNOWN"
    f = pipeline.derived_dir(ev, "volumes") / f"unalloc_{vol.index}.json"
    if f.exists():
        for s, e in json.loads(f.read_text())["ranges"]:
            if s <= offset < e:
                return vol, None, "UNALLOCATED"
    block = (offset - vol.offset) // (vol.fs_block_size or 512)
    for fe in FsEntry.objects.filter(volume=vol, entry_type="FILE", first_offset__isnull=False,
                                     first_offset__lte=offset).order_by("-first_offset")[:200]:
        for addr, length, sparse in fe.runs:
            if not sparse and addr <= block < addr + length:
                return vol, fe, "ALLOCATED"
    return vol, None, "ALLOCATED"


@shared_task(bind=True, acks_late=True)
def run_search(self, search_id, job_id, user_id=None):
    from dfengine.search import compile_query, preview, search

    sj = SearchJob.objects.select_related("evidence").get(pk=search_id)
    ev = sj.evidence
    runner = JobRunner(ProcessingJob.objects.get(pk=job_id))
    try:
        pats = compile_query(sj.query, sj.mode, sj.encodings or ["ascii", "utf-16le"])
        with pipeline.open_source(ev) as src:
            runner.start(f"Searching '{sj.query}'", total=src.size, unit="bytes")
            hits = []
            for off, length, enc in search(src.read, src.size, pats, progress=lambda d, t: runner.progress(d, t)):
                vol, fe, region = _region_for(ev, off)
                hits.append(SearchHit(search=sj, image_offset=off, length=length, encoding=enc, volume=vol, fs_entry=fe,
                                      region=region, preview=preview(src.read, off, length)[:300]))
            SearchHit.objects.bulk_create(hits)
        sj.hit_count = len(hits)
        sj.truncated = len(hits) >= 5000
        sj.status = "DONE"
        sj.save()
        runner.finish({"hits": len(hits)})
    except Exception as exc:
        sj.status = "FAILED"
        sj.save()
        runner.fail(exc)
        raise


def load_builtin_yara():
    """Install the bundled rule set (idempotent)."""
    import hashlib

    from .models import YaraRuleSet

    src = (pipeline.DEFAULT_RULES_DIR / "builtin.yar").read_text()
    sha = hashlib.sha256(src.encode()).hexdigest()
    obj, created = YaraRuleSet.objects.get_or_create(
        name="Built-in starter rules", defaults={"source": src, "sha256": sha, "builtin": True,
                                                 "description": "Heuristic indicators bundled with the platform."})
    if not created and obj.sha256 != sha:
        obj.source, obj.sha256, obj.version = src, sha, obj.version + 1
        obj.save()
    return obj

