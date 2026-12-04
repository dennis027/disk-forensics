from django.conf import settings
from django.contrib.postgres.indexes import GinIndex
from django.db import models

from apps.cases.models import Case
from apps.common.models import TimestampedModel, UUIDModel
from apps.evidence.models import EvidenceItem


class JobStatus(models.TextChoices):
    QUEUED = "QUEUED", "Queued"
    RUNNING = "RUNNING", "Running"
    SUCCEEDED = "SUCCEEDED", "Succeeded"
    PARTIAL = "PARTIAL", "Completed with warnings"
    FAILED = "FAILED", "Failed"
    CANCELLED = "CANCELLED", "Cancelled"


class ProcessingJob(TimestampedModel):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="jobs")
    evidence = models.ForeignKey(EvidenceItem, null=True, blank=True, on_delete=models.CASCADE, related_name="jobs")
    job_type = models.CharField(max_length=40, db_index=True)
    status = models.CharField(max_length=12, choices=JobStatus.choices, default=JobStatus.QUEUED, db_index=True)
    stage = models.CharField(max_length=120, blank=True)
    celery_task_id = models.CharField(max_length=64, blank=True)
    progress_done = models.BigIntegerField(default=0)
    progress_total = models.BigIntegerField(null=True, blank=True)
    progress_unit = models.CharField(max_length=20, blank=True)
    params = models.JSONField(default=dict, blank=True)
    result = models.JSONField(default=dict, blank=True)
    warnings = models.JSONField(default=list, blank=True)
    error = models.TextField(blank=True)
    tool_versions = models.JSONField(default=dict, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT, related_name="+")
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    parent = models.ForeignKey("self", null=True, blank=True, on_delete=models.CASCADE, related_name="children")

    class Meta:
        ordering = ["-created_at"]


class Volume(UUIDModel):
    evidence = models.ForeignKey(EvidenceItem, on_delete=models.CASCADE, related_name="volumes")
    index = models.IntegerField()
    slot = models.IntegerField(null=True)
    vs_type = models.CharField(max_length=30, blank=True)
    start_sector = models.BigIntegerField()
    length_sectors = models.BigIntegerField()
    sector_size = models.IntegerField(default=512)
    description = models.CharField(max_length=200)
    allocated = models.BooleanField()
    is_meta = models.BooleanField(default=False)
    fs_type = models.CharField(max_length=20, blank=True)
    fs_label = models.CharField(max_length=100, blank=True)
    fs_serial = models.CharField(max_length=20, blank=True)
    fs_block_size = models.IntegerField(null=True)
    fs_block_count = models.BigIntegerField(null=True)
    analysis_status = models.CharField(max_length=12, default="OK")
    status_reason = models.TextField(blank=True)
    entry_count = models.IntegerField(null=True)
    deleted_count = models.IntegerField(null=True)
    unallocated_bytes = models.BigIntegerField(null=True)
    unallocated_method = models.CharField(max_length=40, blank=True)
    deleted_content_support = models.CharField(max_length=10, blank=True)

    class Meta:
        ordering = ["evidence", "index"]

    @property
    def offset(self):
        return self.start_sector * self.sector_size

    def __str__(self):
        return f"vol{self.index} {self.fs_type or self.description}"


class FsEntry(models.Model):
    id = models.BigAutoField(primary_key=True)
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="+")
    evidence = models.ForeignKey(EvidenceItem, on_delete=models.CASCADE, related_name="+")
    volume = models.ForeignKey(Volume, on_delete=models.CASCADE, related_name="entries")
    meta_addr = models.BigIntegerField(null=True)
    meta_seq = models.IntegerField(null=True)
    parent_meta_addr = models.BigIntegerField(null=True)
    name = models.CharField(max_length=1024)
    path = models.TextField()
    parent_path = models.TextField(db_index=False)
    extension = models.CharField(max_length=40, blank=True)
    entry_type = models.CharField(max_length=12)
    size = models.BigIntegerField(default=0)
    allocated = models.BooleanField()
    deleted = models.BooleanField()
    orphan = models.BooleanField(default=False)
    hidden = models.BooleanField(default=False)
    system = models.BooleanField(default=False)
    resident = models.BooleanField(default=False)
    file_attributes = models.IntegerField(null=True)
    mode = models.IntegerField(null=True)
    uid = models.BigIntegerField(null=True)
    gid = models.BigIntegerField(null=True)
    created = models.DateTimeField(null=True)
    modified = models.DateTimeField(null=True)
    changed = models.DateTimeField(null=True)
    accessed = models.DateTimeField(null=True)
    fn_created = models.DateTimeField(null=True)
    fn_modified = models.DateTimeField(null=True)
    fn_changed = models.DateTimeField(null=True)
    fn_accessed = models.DateTimeField(null=True)
    local_time = models.BooleanField(default=False, help_text="FS stores local time (FAT); interpreted as UTC by TSK")
    streams = models.JSONField(default=list, blank=True)
    runs = models.JSONField(default=list, blank=True, help_text="[[block, length], ...] first runs, for hex navigation")
    first_offset = models.BigIntegerField(null=True, help_text="Image byte offset of first data run")
    signature = models.CharField(max_length=80, blank=True)
    ext_mismatch = models.BooleanField(default=False)
    md5 = models.CharField(max_length=32, blank=True)
    sha1 = models.CharField(max_length=40, blank=True)
    sha256 = models.CharField(max_length=64, blank=True, db_index=True)
    recoverability = models.CharField(max_length=20, blank=True,
                                      help_text="For deleted entries: RECOVERABLE / PARTIALLY_OVERWRITTEN / OVERWRITTEN / METADATA_ONLY / RESIDENT")
    anomalies = models.JSONField(default=list, blank=True)

    class Meta:
        indexes = [
            models.Index(fields=["volume", "parent_path"]),
            models.Index(fields=["case", "deleted"]),
            models.Index(fields=["case", "extension"]),
            models.Index(fields=["volume", "meta_addr"]),
            GinIndex(name="fsentry_path_trgm", fields=["path"], opclasses=["gin_trgm_ops"]),
        ]

    def __str__(self):
        return self.path


class RecoveryMethod(models.TextChoices):
    FS_DELETED = "FS_DELETED", "File-system metadata (deleted entry)"
    CARVED = "CARVED", "Signature carving (unallocated space)"


class RecoveredItem(TimestampedModel):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="+")
    evidence = models.ForeignKey(EvidenceItem, on_delete=models.CASCADE, related_name="recovered")
    volume = models.ForeignKey(Volume, null=True, on_delete=models.CASCADE, related_name="+")
    method = models.CharField(max_length=12, choices=RecoveryMethod.choices)
    fs_entry = models.ForeignKey(FsEntry, null=True, blank=True, on_delete=models.CASCADE, related_name="+")
    name = models.CharField(max_length=1024)
    original_path = models.TextField(blank=True)
    image_offset = models.BigIntegerField(null=True)
    length = models.BigIntegerField()
    file_type = models.CharField(max_length=80, blank=True)
    extension = models.CharField(max_length=20, blank=True)
    complete = models.BooleanField(default=True)
    validation = models.CharField(max_length=10, default="UNKNOWN")
    confidence = models.CharField(max_length=10, default="LOW")
    reasons = models.JSONField(default=list, blank=True)
    md5 = models.CharField(max_length=32, blank=True)
    sha256 = models.CharField(max_length=64, blank=True, db_index=True)
    header_hex = models.CharField(max_length=64, blank=True)
    derived_path = models.CharField(max_length=300, blank=True)
    job = models.ForeignKey(ProcessingJob, null=True, on_delete=models.SET_NULL, related_name="+")

    class Meta:
        ordering = ["evidence", "method", "image_offset"]


class ArtifactSource(TimestampedModel):
    """One parsed file (or registry hive / database) and how parsing went."""

    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="+")
    evidence = models.ForeignKey(EvidenceItem, on_delete=models.CASCADE, related_name="artifact_sources")
    fs_entry = models.ForeignKey(FsEntry, null=True, on_delete=models.CASCADE, related_name="+")
    path = models.TextField()
    rule = models.CharField(max_length=80)
    parser = models.CharField(max_length=60)
    parser_version = models.CharField(max_length=20)
    status = models.CharField(max_length=10)
    messages = models.JSONField(default=list, blank=True)
    record_count = models.IntegerField(default=0)
    source_sha256 = models.CharField(max_length=64, blank=True)
    deleted_source = models.BooleanField(default=False)


class Artifact(models.Model):
    id = models.BigAutoField(primary_key=True)
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="+")
    evidence = models.ForeignKey(EvidenceItem, on_delete=models.CASCADE, related_name="+")
    source = models.ForeignKey(ArtifactSource, on_delete=models.CASCADE, related_name="artifacts")
    fs_entry = models.ForeignKey(FsEntry, null=True, on_delete=models.CASCADE, related_name="+")
    artifact_type = models.CharField(max_length=40, db_index=True)
    summary = models.TextField()
    primary_ts = models.DateTimeField(null=True, db_index=True)
    user = models.CharField(max_length=200, blank=True)
    data = models.JSONField(default=dict)
    locator = models.JSONField(default=dict, blank=True)

    class Meta:
        indexes = [models.Index(fields=["case", "artifact_type"]), GinIndex(fields=["data"], name="artifact_data_gin")]


class TimelineEvent(models.Model):
    id = models.BigAutoField(primary_key=True)
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="+")
    evidence = models.ForeignKey(EvidenceItem, on_delete=models.CASCADE, related_name="+")
    ts = models.DateTimeField(db_index=True)
    ts_original = models.CharField(max_length=80, blank=True)
    ts_source_format = models.CharField(max_length=30, blank=True)
    ts_kind = models.CharField(max_length=80)
    category = models.CharField(max_length=20, db_index=True)
    description = models.TextField()
    source_type = models.CharField(max_length=20)  # FILESYSTEM / ARTIFACT / RECOVERY
    artifact = models.ForeignKey(Artifact, null=True, on_delete=models.CASCADE, related_name="+")
    fs_entry = models.ForeignKey(FsEntry, null=True, on_delete=models.CASCADE, related_name="+")
    user = models.CharField(max_length=200, blank=True)
    confidence = models.CharField(max_length=10, default="HIGH")
    caveats = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["ts", "id"]
        indexes = [models.Index(fields=["case", "ts"]), models.Index(fields=["case", "category", "ts"])]


class AnalystVerdict(models.TextChoices):
    NOT_REVIEWED = "NOT_REVIEWED", "Not reviewed"
    BENIGN = "BENIGN", "Benign"
    SUSPICIOUS = "SUSPICIOUS", "Suspicious"
    CONFIRMED_MALICIOUS = "CONFIRMED_MALICIOUS", "Confirmed malicious (analyst)"


class SuspiciousResult(TimestampedModel):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="+")
    evidence = models.ForeignKey(EvidenceItem, on_delete=models.CASCADE, related_name="+")
    fs_entry = models.ForeignKey(FsEntry, null=True, on_delete=models.CASCADE, related_name="+")
    recovered = models.ForeignKey(RecoveredItem, null=True, on_delete=models.CASCADE, related_name="+")
    path = models.TextField()
    sha256 = models.CharField(max_length=64, blank=True, db_index=True)
    score = models.IntegerField(default=0)
    assessment = models.CharField(max_length=20)
    result = models.JSONField(default=dict)
    analyst_verdict = models.CharField(max_length=20, choices=AnalystVerdict.choices, default=AnalystVerdict.NOT_REVIEWED)
    verdict_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT, related_name="+")
    verdict_note = models.TextField(blank=True)
    reputation = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-score"]


class YaraRuleSet(TimestampedModel):
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)
    source = models.TextField()
    sha256 = models.CharField(max_length=64)
    enabled = models.BooleanField(default=True)
    version = models.IntegerField(default=1)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT, related_name="+")
    updated_at = models.DateTimeField(auto_now=True)
    builtin = models.BooleanField(default=False)


class SearchJob(TimestampedModel):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="+")
    evidence = models.ForeignKey(EvidenceItem, on_delete=models.CASCADE, related_name="+")
    query = models.CharField(max_length=500)
    mode = models.CharField(max_length=10)  # TEXT / REGEX / HEX
    encodings = models.JSONField(default=list)
    status = models.CharField(max_length=12, default="QUEUED")
    hit_count = models.IntegerField(default=0)
    truncated = models.BooleanField(default=False)
    job = models.ForeignKey(ProcessingJob, null=True, on_delete=models.SET_NULL, related_name="+")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")


class SearchHit(models.Model):
    id = models.BigAutoField(primary_key=True)
    search = models.ForeignKey(SearchJob, on_delete=models.CASCADE, related_name="hits")
    image_offset = models.BigIntegerField()
    length = models.IntegerField()
    encoding = models.CharField(max_length=12)
    volume = models.ForeignKey(Volume, null=True, on_delete=models.SET_NULL, related_name="+")
    fs_entry = models.ForeignKey(FsEntry, null=True, on_delete=models.SET_NULL, related_name="+")
    region = models.CharField(max_length=20, blank=True)  # ALLOCATED / UNALLOCATED / UNPARTITIONED
    preview = models.CharField(max_length=300)

    class Meta:
        ordering = ["image_offset"]
