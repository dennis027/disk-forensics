"""Run Celery tasks inside the API process (DFIR_INPROCESS_TASKS=true).

For single-container hosting with no Redis (Render's free web service). `apply_async` hands
the task to one background thread instead of a broker, so a request returns immediately and
the job's progress still streams to the browser. One thread keeps memory use predictable:
jobs run one after another in the order they were queued.

What this gives up compared with the Compose stack: the separate, network-less forensic
worker with a read-only evidence mount. Untrusted evidence is parsed in the API process.
That trade-off is documented in docs/deploy-render.md.
"""

import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

log = logging.getLogger("dfir.inprocess")
_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="dfir-task")


def enabled() -> bool:
    return str(os.environ.get("DFIR_INPROCESS_TASKS", "")).lower() in ("1", "true", "yes", "on")


def _run(task, args, kwargs):
    from django.db import close_old_connections, connections

    close_old_connections()
    try:
        result = task.apply(args=args, kwargs=kwargs, throw=False)
        if result.failed():
            log.error("task %s failed: %s", task.name, result.result)
    except Exception:
        log.exception("task %s crashed", task.name)
    finally:
        connections.close_all()


def install(app):
    """Route every task's apply_async to the background thread."""
    from celery.app.task import Task

    def apply_async(self, args=None, kwargs=None, **options):
        _pool.submit(_run, self, args or (), kwargs or {})
        return None

    Task.apply_async = apply_async
    log.info("Celery tasks run in-process on a background thread")


_periodic_started = False


def start_periodic_tasks():
    """Stand-in for celery beat: queue CELERY_BEAT_SCHEDULE entries on their interval."""
    global _periodic_started
    if _periodic_started:
        return
    _periodic_started = True
    from django.conf import settings

    from config.celery import app

    schedule = [(e["task"], float(e["schedule"])) for e in settings.CELERY_BEAT_SCHEDULE.values()]

    def loop():
        due = {name: time.monotonic() + interval for name, interval in schedule}
        while True:
            time.sleep(30)
            now = time.monotonic()
            for name, interval in schedule:
                if now >= due[name]:
                    due[name] = now + interval
                    app.tasks[name].apply_async()

    threading.Thread(target=loop, name="dfir-periodic", daemon=True).start()


def run_boot_tasks():
    """Run `manage.py render_boot` on a thread of the server process, once."""
    def boot():
        from django.core.management import call_command
        from django.db import connections

        try:
            call_command("render_boot")
        except Exception:
            log.exception("render_boot failed")
        finally:
            connections.close_all()

    threading.Thread(target=boot, name="dfir-boot", daemon=True).start()
