"""Evidence ingest (queue 'ingest' — the only worker with write access to the
evidence store) and integrity verification (queue 'forensic', read-only)."""

import hashlib
import logging
import os
import shutil
import stat
import time
from pathlib import Path

from celery import shared_task
from django.conf import settings
from django.db import transaction

from apps.analysis.runtime import JobRunner
from apps.audit.service import record
from apps.common.safepath import contained

from . import custody
from .models import CustodyAction, EvidenceItem, EvidenceSegment, HashPhase, HashRecord, HashScope, IntegrityStatus

log = logging.getLogger(__name__)
CHUNK = 4 * 1024 * 1024


def resolve_source(source: dict) -> list[Path]:
    """Turn an ingest source description into concrete, contained file paths."""
    kind = source["kind"]
    root = {"upload": settings.INCOMING_ROOT, "import": settings.IMPORT_ROOT, "demo": settings.DEMO_ROOT}[kind]
    paths = [contained(root, p) for p in source["paths"]]
    for p in paths:
        if not p.is_file() or p.is_symlink():
            raise FileNotFoundError(f"source is not a regular file: {p.name}")
    return paths


def _segments_for(first: Path, fmt: str, provided: list[Path]) -> list[Path]:
    if fmt == "E01":
        import pyewf

        found = [Path(p) for p in pyewf.glob(str(first))]
        return found or provided
    if len(provided) > 1:
        return sorted(provided)
    from dfengine.image import raw_segments

    return [Path(p) for p in raw_segments(first)]


def _copy_and_hash(src: Path, dst: Path, on_bytes) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    with open(src, "rb") as fin, open(dst, "xb") as fout:
        while chunk := fin.read(CHUNK):
            fout.write(chunk)
            h.update(chunk)
            n += len(chunk)
            on_bytes(len(chunk))
        fout.flush()
        os.fsync(fout.fileno())
    return h.hexdigest(), n


@shared_task(bind=True, acks_late=True)
def ingest_evidence(self, evidence_id: str, source: dict, job_id: str, user_id=None):
    from dfengine.hashing import hash_files, hash_media
    from dfengine.image import detect_format, open_image

    from apps.accounts.models import User
    from apps.analysis.models import ProcessingJob

    ev = EvidenceItem.objects.get(pk=evidence_id)
    user = User.objects.filter(pk=user_id).first()
    runner = JobRunner(ProcessingJob.objects.get(pk=job_id))
    runner.job.celery_task_id = self.request.id or ""
    store = settings.EVIDENCE_ROOT / str(ev.id)
    try:
        provided = resolve_source(source)
        first = sorted(provided)[0]
        fmt = detect_format(first)
        if ev.fmt and ev.fmt in ("RAW", "DD", "IMG") and fmt == "RAW":
            fmt = ev.fmt
        segments = _segments_for(first, fmt, provided)
        total = sum(p.stat().st_size for p in segments)
        if total > settings.MAX_UPLOAD_BYTES:
            raise ValueError(f"evidence exceeds configured size limit ({total} bytes)")

        # 1. Copy into the content-addressed store, hashing as we go.
        runner.start("Copying into evidence store", total=total, unit="bytes")
        store.mkdir(mode=0o700, parents=True, exist_ok=False)
        done = 0

        def on_bytes(n):
            nonlocal done
            done += n
            runner.progress(done)

        seg_rows = []
        for i, src in enumerate(segments):
            name = f"segment{i:03d}{src.suffix.lower()}" if fmt != "E01" else src.name.replace("/", "_")
            sha, size = _copy_and_hash(src, store / name, on_bytes)
            os.chmod(store / name, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)  # 0444
            seg_rows.append(EvidenceSegment(evidence=ev, index=i, filename=name, size=size, sha256=sha))
        os.chmod(store, 0o555)
        EvidenceSegment.objects.bulk_create(seg_rows)
        ev.store_dir = str(ev.id)
        ev.fmt = fmt
        ev.container_size = total
        ev.original_filename = first.name
        ev.save()
        custody.add_event(ev, CustodyAction.INGESTED, user, to_party="Evidence store (read-only)",
                          location=f"evidence_store/{ev.id}", purpose="Ingest for analysis",
                          notes=f"{len(seg_rows)} segment(s), {total} bytes, format {fmt}")

        # 2. Container hash (as stored) and media hash (decoded stream).
        stored_paths = ev.segment_paths()
        runner.stage("Hashing container", total=total, unit="bytes")
        t0 = time.monotonic()
        ch = hash_files(stored_paths, progress=lambda d, t: runner.progress(d, t))
        HashRecord.objects.create(evidence=ev, phase=HashPhase.INGEST, scope=HashScope.CONTAINER, bytes_hashed=total,
                                  duration_seconds=time.monotonic() - t0, computed_by=user, job=runner.job,
                                  tool="dfengine.hashing (hashlib)", **ch)
        with open_image(stored_paths[0], fmt) as src:
            ev.media_size = src.size
            ev.sector_size = src.sector_size
            ev.container_metadata = {k: v for k, v in src.metadata.items()}
            runner.stage("Hashing media stream", total=src.size, unit="bytes")
            t0 = time.monotonic()
            mh = hash_media(src, progress=lambda d, t: runner.progress(d, t))
        dur = time.monotonic() - t0

        # 3. Compare against every reference we have.
        refs, mismatch = [], False
        stored = (ev.container_metadata or {}).get("stored_hashes", {})
        for algo in ("md5", "sha1", "sha256"):
            if stored.get(algo):
                ok = stored[algo] == mh[algo]
                refs.append({"reference": f"EWF stored {algo.upper()}", "match": ok})
                mismatch |= not ok
            declared = getattr(ev, f"declared_{algo}")
            if declared:
                ok = declared.lower() == mh[algo]
                refs.append({"reference": f"Declared acquisition {algo.upper()}", "match": ok})
                mismatch |= not ok
        HashRecord.objects.create(
            evidence=ev, phase=HashPhase.INGEST, scope=HashScope.MEDIA, bytes_hashed=ev.media_size, duration_seconds=dur,
            computed_by=user, job=runner.job, tool="dfengine.hashing over pytsk3/pyewf media stream",
            reference="; ".join(r["reference"] for r in refs), matches_reference=(not mismatch) if refs else None, **mh)
        ev.integrity_status = IntegrityStatus.MISMATCH if mismatch else (IntegrityStatus.VERIFIED if refs else IntegrityStatus.UNVERIFIED)
        ev.save()
        custody.add_event(ev, CustodyAction.VERIFIED, user, purpose="Ingest integrity check",
                          notes="; ".join(f"{r['reference']}: {'MATCH' if r['match'] else 'MISMATCH'}" for r in refs)
                          or "No reference hash available; ingest hashes recorded as the baseline")
        record(user, "evidence.ingested", obj=ev, details={"format": fmt, "media_sha256": mh["sha256"],
                                                            "integrity": ev.integrity_status, "references": refs})
        if source["kind"] == "upload":
            for p in provided:
                p.unlink(missing_ok=True)
            try:
                provided[0].parent.rmdir()
            except OSError:
                pass
        runner.finish({"media": mh, "container": ch, "references": refs, "integrity": ev.integrity_status})
        if source.get("then_analyze"):
            from apps.analysis.tasks import run_full_analysis

            child = JobRunner.create(ev.case, ev, "FULL_ANALYSIS", user)
            run_full_analysis.apply_async(args=[str(ev.id), str(child.job.id), user_id], queue="forensic")
    except Exception as exc:
        ev.integrity_status = IntegrityStatus.ERROR
        ev.save(update_fields=["integrity_status"])
        # A failed ingest must not leave a partial copy that could be mistaken for evidence.
        if store.exists() and not EvidenceSegment.objects.filter(evidence=ev).exists():
            os.chmod(store, 0o700)
            shutil.rmtree(store, ignore_errors=True)
        runner.fail(exc)
        record(user, "evidence.ingest_failed", obj=ev, details={"error": str(exc)})
        raise


def verify_media(ev: EvidenceItem, phase: str, runner: JobRunner, user=None) -> HashRecord:
    """Recompute container + media hashes and compare with the ingest baseline."""
    from dfengine.hashing import hash_files, hash_media
    from dfengine.image import open_image

    baseline_media = ev.hashes.filter(phase=HashPhase.INGEST, scope=HashScope.MEDIA).first()
    baseline_cont = ev.hashes.filter(phase=HashPhase.INGEST, scope=HashScope.CONTAINER).first()
    paths = ev.segment_paths()
    runner.stage(f"{phase}: hashing container", total=ev.container_size, unit="bytes")
    ch = hash_files(paths, progress=lambda d, t: runner.progress(d, t))
    cont_ok = baseline_cont.sha256 == ch["sha256"] if baseline_cont else None
    HashRecord.objects.create(evidence=ev, phase=phase, scope=HashScope.CONTAINER, bytes_hashed=ev.container_size or 0,
                              computed_by=user, job=runner.job, reference="Ingest container hash",
                              matches_reference=cont_ok, tool="dfengine.hashing (hashlib)", **ch)
    with open_image(paths[0], ev.fmt) as src:
        runner.stage(f"{phase}: hashing media", total=src.size, unit="bytes")
        t0 = time.monotonic()
        mh = hash_media(src, progress=lambda d, t: runner.progress(d, t))
    ok = baseline_media.sha256 == mh["sha256"] if baseline_media else None
    rec = HashRecord.objects.create(evidence=ev, phase=phase, scope=HashScope.MEDIA, bytes_hashed=ev.media_size or 0,
                                    duration_seconds=time.monotonic() - t0, computed_by=user, job=runner.job,
                                    reference="Ingest media hash", matches_reference=ok,
                                    tool="dfengine.hashing over pytsk3/pyewf media stream", **mh)
    with transaction.atomic():
        ev.refresh_from_db()
        # A re-verification proves the evidence is unchanged since ingest; it does not
        # upgrade UNVERIFIED (no external reference) to VERIFIED. Only a mismatch changes status.
        if ok is False or cont_ok is False:
            ev.integrity_status = IntegrityStatus.MISMATCH
            ev.save(update_fields=["integrity_status"])
    custody.add_event(ev, CustodyAction.VERIFIED, user, purpose=f"{phase.replace('_', ' ').title()} verification",
                      notes=f"media SHA-256 {'MATCHES' if ok else 'DOES NOT MATCH'} ingest baseline; "
                            f"container {'matches' if cont_ok else 'DOES NOT MATCH'}")
    record(user, "evidence.verified", obj=ev, details={"phase": phase, "media_match": ok, "container_match": cont_ok})
    return rec


@shared_task(bind=True, acks_late=True)
def verify_evidence(self, evidence_id: str, job_id: str, user_id=None, phase: str = HashPhase.MANUAL):
    from apps.accounts.models import User
    from apps.analysis.models import ProcessingJob

    ev = EvidenceItem.objects.get(pk=evidence_id)
    runner = JobRunner(ProcessingJob.objects.get(pk=job_id))
    user = User.objects.filter(pk=user_id).first()
    try:
        runner.start("Verifying integrity", unit="bytes")
        rec = verify_media(ev, phase, runner, user)
        runner.finish({"sha256": rec.sha256, "matches": rec.matches_reference})
    except Exception as exc:
        runner.fail(exc)
        raise
