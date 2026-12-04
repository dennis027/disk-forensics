"""Start-up tasks for single-container hosting without a persistent disk (Render free plan).

The database (Neon) outlives the container; the evidence store does not. On every boot:

1. Jobs left QUEUED or RUNNING by the previous container are marked FAILED. Nothing is
   still working on them, and leaving them "running" would be misleading.
2. If the demo case does not exist yet, it is loaded through the normal pipeline.
3. If it does, any of its evidence files missing from the store are copied back from the
   copy bundled in the image. A file is restored only if its SHA-256 equals the hash recorded
   at ingest, and each restoration is written to the chain of custody. Anything that does not
   match is left missing and reported.

Uploaded (non-demo) evidence cannot be restored this way. It is reported so the operator knows.
"""

import hashlib
import os
import shutil
import stat

from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.utils import timezone

from apps.analysis.models import JobStatus, ProcessingJob
from apps.cases.models import Case
from apps.evidence import custody
from apps.evidence.models import CustodyAction, EvidenceItem


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class Command(BaseCommand):
    help = "Boot-time housekeeping for hosts whose evidence store is not persistent"

    def handle(self, *args, **opts):
        for root in (settings.EVIDENCE_ROOT, settings.INCOMING_ROOT / "tmp", settings.DERIVED_ROOT, settings.SCRATCH_ROOT):
            root.mkdir(parents=True, exist_ok=True)

        stale = ProcessingJob.objects.filter(status__in=[JobStatus.QUEUED, JobStatus.RUNNING])
        n = stale.update(status=JobStatus.FAILED, finished_at=timezone.now(),
                         error="Interrupted: the server restarted before this job finished. Run it again.")
        if n:
            self.stdout.write(f"marked {n} interrupted job(s) as failed")

        demo = Case.objects.filter(is_demo=True).first()
        if demo is None:
            call_command("load_demo")
            self._demo_account()
            return
        self._demo_account()

        for ev in EvidenceItem.objects.filter(case__is_demo=True, is_synthetic=True).exclude(store_dir=""):
            self._restore_demo(ev)

        lost = [e.evidence_number for e in EvidenceItem.objects.filter(case__is_demo=False).exclude(store_dir="")
                if not all(os.path.exists(p) for p in e.segment_paths())]
        if lost:
            self.stdout.write(self.style.WARNING(
                f"{len(lost)} uploaded evidence item(s) have no files in this container (not persistent): {', '.join(lost)}"))

    def _demo_account(self):
        from apps.accounts.demo import ensure_demo_account

        msg = ensure_demo_account()  # joins the demo case, which may have just been created
        if msg:
            self.stdout.write(msg)

    def _restore_demo(self, ev):
        store = settings.EVIDENCE_ROOT / ev.store_dir
        for seg in ev.segments.order_by("index"):
            dest = store / seg.filename
            if dest.exists():
                continue
            src = settings.DEMO_ROOT / "evidence" / seg.filename
            if not src.is_file() or sha256_of(src) != seg.sha256:
                self.stdout.write(self.style.ERROR(
                    f"{ev.evidence_number}: bundled copy of {seg.filename} is missing or does not match the ingest hash; not restored"))
                continue
            store.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            os.chmod(dest, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            custody.add_event(ev, CustodyAction.VERIFIED, None, purpose="Evidence store restored after server restart",
                              notes=f"{seg.filename} copied from the image's bundled demo evidence; "
                                    f"SHA-256 {seg.sha256} matches the ingest record.")
            self.stdout.write(f"{ev.evidence_number}: restored {seg.filename} (SHA-256 verified)")
