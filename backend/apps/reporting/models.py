from django.conf import settings
from django.db import models

from apps.cases.models import Case
from apps.common.models import TimestampedModel


class Report(TimestampedModel):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="reports")
    title = models.CharField(max_length=300)
    fmt = models.CharField("format", max_length=4, choices=[("PDF", "PDF"), ("HTML", "HTML")])
    status = models.CharField(max_length=12, default="QUEUED")
    generated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    template_version = models.CharField(max_length=20, default="1.0")
    options = models.JSONField(default=dict, blank=True)
    sha256 = models.CharField(max_length=64, blank=True)
    size = models.BigIntegerField(null=True)
    derived_path = models.CharField(max_length=300, blank=True)
    snapshot = models.JSONField(default=dict, blank=True)
    error = models.TextField(blank=True)
    job = models.ForeignKey("analysis.ProcessingJob", null=True, on_delete=models.SET_NULL, related_name="+")

    class Meta:
        ordering = ["-created_at"]
