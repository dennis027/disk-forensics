"""Processing-job lifecycle: real progress from worker state, pushed to clients."""

import asyncio
import logging
import time
import traceback

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from django.conf import settings
from django.utils import timezone

from .models import JobStatus, ProcessingJob

log = logging.getLogger(__name__)


def job_payload(job: ProcessingJob) -> dict:
    return {
        "id": str(job.id), "job_type": job.job_type, "status": job.status, "stage": job.stage,
        "progress_done": job.progress_done, "progress_total": job.progress_total, "progress_unit": job.progress_unit,
        "evidence": str(job.evidence_id) if job.evidence_id else None, "parent": str(job.parent_id) if job.parent_id else None,
        "error": job.error, "warnings": job.warnings[-5:], "started_at": job.started_at.isoformat() if job.started_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
    }


_server_loop: asyncio.AbstractEventLoop | None = None


def remember_event_loop():
    """Called from a WebSocket consumer: the event loop that serves the sockets."""
    global _server_loop
    _server_loop = asyncio.get_running_loop()


def publish(job: ProcessingJob):
    try:
        layer = get_channel_layer()
        if layer is None:
            return
        message = (f"case_{job.case_id}", {"type": "job.update", "job": job_payload(job)})
        if settings.INPROCESS_TASKS and _server_loop is not None and _server_loop.is_running():
            # In-process tasks run on a worker thread. The in-memory channel layer's queues belong
            # to the server's event loop, so the message must be delivered on that loop.
            asyncio.run_coroutine_threadsafe(layer.group_send(*message), _server_loop)
        else:
            async_to_sync(layer.group_send)(*message)
    except Exception:  # realtime is best-effort; state is always in the DB
        log.debug("publish failed", exc_info=True)


class JobRunner:
    def __init__(self, job: ProcessingJob):
        self.job = job
        self._last = 0.0

    @classmethod
    def create(cls, case, evidence, job_type, user=None, parent=None, params=None):
        job = ProcessingJob.objects.create(case=case, evidence=evidence, job_type=job_type, created_by=user,
                                           parent=parent, params=params or {})
        publish(job)
        return cls(job)

    def start(self, stage="", total=None, unit=""):
        from dfengine import tool_versions

        j = self.job
        j.status = JobStatus.RUNNING
        j.stage = stage
        j.progress_done = 0
        j.progress_total = total
        j.progress_unit = unit
        j.started_at = j.started_at or timezone.now()
        j.tool_versions = tool_versions()
        j.save()
        publish(j)

    def stage(self, stage, total=None, unit=""):
        j = self.job
        j.stage, j.progress_done, j.progress_total, j.progress_unit = stage, 0, total, unit
        j.save(update_fields=["stage", "progress_done", "progress_total", "progress_unit"])
        publish(j)

    def progress(self, done, total=None):
        j = self.job
        j.progress_done = done
        if total is not None:
            j.progress_total = total
        now = time.monotonic()
        if now - self._last >= 0.5 or (j.progress_total and done >= j.progress_total):
            self._last = now
            j.save(update_fields=["progress_done", "progress_total"])
            publish(j)

    def warn(self, msg):
        self.job.warnings.append(str(msg)[:1000])
        self.job.save(update_fields=["warnings"])

    def finish(self, result=None):
        j = self.job
        j.status = JobStatus.PARTIAL if j.warnings else JobStatus.SUCCEEDED
        j.result = result or {}
        j.finished_at = timezone.now()
        if j.progress_total:
            j.progress_done = j.progress_total
        j.save()
        publish(j)

    def fail(self, exc):
        j = self.job
        j.status = JobStatus.FAILED
        j.error = f"{type(exc).__name__}: {exc}"
        j.result = {"traceback": traceback.format_exc()[-4000:]}
        j.finished_at = timezone.now()
        j.save()
        publish(j)
        log.exception("job %s failed", j.id)
