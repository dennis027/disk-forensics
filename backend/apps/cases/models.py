from django.conf import settings
from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.contenttypes.models import ContentType
from django.db import models

from apps.common.models import TimestampedModel, UUIDModel


class CaseStatus(models.TextChoices):
    OPEN = "OPEN", "Open"
    IN_PROGRESS = "IN_PROGRESS", "In progress"
    REVIEW = "REVIEW", "Under review"
    CLOSED = "CLOSED", "Closed"
    ARCHIVED = "ARCHIVED", "Archived"


READ_ONLY_STATUSES = {CaseStatus.CLOSED, CaseStatus.ARCHIVED}


class Case(TimestampedModel):
    case_number = models.CharField(max_length=40, unique=True)
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    status = models.CharField(max_length=20, choices=CaseStatus.choices, default=CaseStatus.OPEN)
    classification = models.CharField(max_length=40, default="CONFIDENTIAL")
    case_type = models.CharField(max_length=80, blank=True, help_text="e.g. Data exfiltration, Malware, Insider")
    lead = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="led_cases")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    opened_at = models.DateTimeField(auto_now_add=True)
    closed_at = models.DateTimeField(null=True, blank=True)
    source_timezone = models.CharField(max_length=64, default="UTC",
                                       help_text="Timezone assumed for evidence timestamps stored as local time (FAT, EXIF)")
    is_demo = models.BooleanField(default=False)

    class Meta:
        ordering = ["-opened_at"]

    def __str__(self):
        return f"{self.case_number} {self.title}"


class CaseRole(models.TextChoices):
    LEAD = "LEAD", "Lead investigator"
    ANALYST = "ANALYST", "Analyst"
    REVIEWER = "REVIEWER", "Reviewer (read-only)"


class CaseMembership(UUIDModel):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="memberships")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="case_memberships")
    case_role = models.CharField(max_length=20, choices=CaseRole.choices, default=CaseRole.ANALYST)
    added_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    added_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [("case", "user")]


class FindingNature(models.TextChoices):
    OBSERVED_FACT = "OBSERVED_FACT", "Observed fact"
    AUTOMATED_DETECTION = "AUTOMATED_DETECTION", "Automated detection"
    ANALYST_INTERPRETATION = "ANALYST_INTERPRETATION", "Analyst interpretation"


class Severity(models.TextChoices):
    INFO = "INFO", "Informational"
    LOW = "LOW", "Low"
    MEDIUM = "MEDIUM", "Medium"
    HIGH = "HIGH", "High"
    CRITICAL = "CRITICAL", "Critical"


class Finding(TimestampedModel):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="findings")
    title = models.CharField(max_length=300)
    nature = models.CharField(max_length=30, choices=FindingNature.choices)
    severity = models.CharField(max_length=10, choices=Severity.choices, default=Severity.MEDIUM)
    category = models.CharField(max_length=40, blank=True)
    narrative = models.TextField()
    status = models.CharField(max_length=20, choices=[("DRAFT", "Draft"), ("REVIEWED", "Reviewed")], default="DRAFT")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    reviewer = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT, related_name="+")
    reviewed_at = models.DateTimeField(null=True, blank=True)
    include_in_report = models.BooleanField(default=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["created_at"]


class FindingReference(UUIDModel):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="references")
    content_type = models.ForeignKey(ContentType, on_delete=models.PROTECT)
    object_id = models.CharField(max_length=64)
    target = GenericForeignKey("content_type", "object_id")
    note = models.CharField(max_length=500, blank=True)


class Note(TimestampedModel):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="notes")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    body = models.TextField()
    content_type = models.ForeignKey(ContentType, null=True, blank=True, on_delete=models.PROTECT)
    object_id = models.CharField(max_length=64, blank=True)
    target = GenericForeignKey("content_type", "object_id")
    updated_at = models.DateTimeField(auto_now=True)
    revisions = models.JSONField(default=list, blank=True, help_text="Previous bodies with timestamps")

    class Meta:
        ordering = ["-created_at"]


class Tag(UUIDModel):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="tags")
    name = models.CharField(max_length=60)
    color = models.CharField(max_length=9, default="#f59e0b")

    class Meta:
        unique_together = [("case", "name")]


class TaggedItem(UUIDModel):
    tag = models.ForeignKey(Tag, on_delete=models.CASCADE, related_name="items")
    content_type = models.ForeignKey(ContentType, on_delete=models.PROTECT)
    object_id = models.CharField(max_length=64)
    target = GenericForeignKey("content_type", "object_id")
    tagged_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    tagged_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [("tag", "content_type", "object_id")]


class Bookmark(TimestampedModel):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="bookmarks")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="+")
    content_type = models.ForeignKey(ContentType, on_delete=models.PROTECT)
    object_id = models.CharField(max_length=64)
    target = GenericForeignKey("content_type", "object_id")
    label = models.CharField(max_length=200, blank=True)

    class Meta:
        unique_together = [("user", "content_type", "object_id")]
