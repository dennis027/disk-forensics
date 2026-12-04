"""Optional hash-reputation enrichment (queue 'enrich').

Runs on a worker that has network egress but NO evidence volume mounted.
Only the SHA-256 leaves the platform — never file content.
"""

import json
import urllib.request

from celery import shared_task
from django.conf import settings

from .models import ProcessingJob, SuspiciousResult
from .runtime import JobRunner


@shared_task(bind=True, acks_late=True, rate_limit="4/m")
def vt_lookup(self, result_id, job_id):
    sr = SuspiciousResult.objects.get(pk=result_id)
    runner = JobRunner(ProcessingJob.objects.get(pk=job_id))
    runner.start("VirusTotal hash lookup")
    try:
        if not sr.sha256:
            raise ValueError("no SHA-256 for this item")
        req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{sr.sha256}",
                                     headers={"x-apikey": settings.VIRUSTOTAL_API_KEY, "User-Agent": "dfir-platform"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = json.loads(resp.read(2_000_000))
            attrs = body.get("data", {}).get("attributes", {})
            rep = {"found": True, "last_analysis_stats": attrs.get("last_analysis_stats"),
                   "meaningful_name": attrs.get("meaningful_name"), "first_submission_date": attrs.get("first_submission_date"),
                   "reputation": attrs.get("reputation"), "type_description": attrs.get("type_description")}
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                rep = {"found": False, "note": "Hash not known to VirusTotal (absence is not evidence of safety)."}
            else:
                raise
        sr.reputation = {"virustotal": rep}
        sr.save(update_fields=["reputation"])
        runner.finish(rep)
    except Exception as exc:
        runner.fail(exc)
        raise
