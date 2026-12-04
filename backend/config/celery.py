import os

from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
app = Celery("dfir")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks(["apps.evidence", "apps.analysis", "apps.reporting", "apps.audit"])

from . import inprocess  # noqa: E402

if inprocess.enabled():
    inprocess.install(app)
