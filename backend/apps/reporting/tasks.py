import hashlib
import logging
import shutil
import time
from pathlib import Path

from celery import shared_task
from django.conf import settings
from django.template.loader import render_to_string

from apps.analysis.models import ProcessingJob
from apps.analysis.runtime import JobRunner
from apps.audit.service import record

from .builder import build_context
from .models import Report

log = logging.getLogger(__name__)


@shared_task(bind=True, acks_late=True)
def generate_report(self, report_id, job_id):
    rep = Report.objects.select_related("case", "generated_by").get(pk=report_id)
    runner = JobRunner(ProcessingJob.objects.get(pk=job_id))
    runner.start("Assembling report", total=3, unit="steps")
    try:
        ctx = build_context(rep.case, rep.options, rep.generated_by)
        ctx["report"] = rep
        runner.progress(1)
        html = render_to_string("reporting/report.html", ctx)
        out_dir = settings.DERIVED_ROOT / str(rep.case_id) / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        if rep.fmt == "PDF":
            from weasyprint import HTML

            runner.stage("Rendering PDF", total=3, unit="steps")
            runner.progress(2)
            data = HTML(string=html, base_url=str(Path(__file__).parent)).write_pdf()
        else:
            data = html.encode("utf-8")
        sha = hashlib.sha256(data).hexdigest()
        path = out_dir / f"{rep.case.case_number}_{int(time.time())}_{sha[:12]}.{rep.fmt.lower()}"
        path.write_bytes(data)
        path.chmod(0o440)
        rep.sha256, rep.size, rep.status = sha, len(data), "READY"
        rep.derived_path = str(path.relative_to(settings.DERIVED_ROOT))
        rep.snapshot = {"findings": ctx["finding_count"], "evidence": [r["ev"].evidence_number for r in ctx["evidence_rows"]],
                        "timeline_events": len(ctx["timeline"]), "audit_head": ctx["audit"].get("head_hash"),
                        "tool_versions": ctx["tool_versions"]}
        rep.save()
        record(rep.generated_by, "report.generated", obj=rep, case=rep.case, details={"sha256": sha, "format": rep.fmt})
        runner.finish({"sha256": sha, "size": len(data)})
    except Exception as exc:
        rep.status, rep.error = "FAILED", str(exc)
        rep.save()
        runner.fail(exc)
        raise


@shared_task
def cleanup_scratch():
    root = settings.SCRATCH_ROOT
    if not root.exists():
        return 0
    n = 0
    cutoff = time.time() - 6 * 3600
    for p in root.iterdir():
        try:
            if p.stat().st_mtime < cutoff:
                shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink()
                n += 1
        except OSError:
            pass
    return n
