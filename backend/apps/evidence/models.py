from django.conf import settings
from django.db import models

from apps.cases.models import Case
from apps.common.models import TimestampedModel, UUIDModel


class EvidenceKind(models.TextChoices):
    DISK_IMAGE = "DISK_IMAGE", "Disk image"
    REMOVABLE_IMAGE = "REMOVABLE_IMAGE", "Removable media image"
    PARTITION_IMAGE = "PARTITION_IMAGE", "Partition / volume image"


class EvidenceFormat(models.TextChoices):
    E01 = "E01", "EnCase / EWF (E01)"
    RAW = "RAW", "RAW"
    DD = "DD", "DD"
    IMG = "IMG", "IMG"
    AFF4 = "AFF4", "AFF4"


class IntegrityStatus(models.TextChoices):
    PENDING = "PENDING", "Pending ingest"
    UNVERIFIED = "UNVERIFIED", "Not yet verified"
    VERIFIED = "VERIFIED", "Verified"
    MISMATCH = "MISMATCH", "HASH MISMATCH"
    ERROR = "ERROR", "Error"


class EvidenceItem(TimestampedModel):
    case = models.ForeignKey(Case, on_delete=models.PROTECT, related_name="evidence")
    evidence_number = models.CharField(max_length=60, unique=True)
    label = models.CharField(max_length=200)
    kind = models.CharField(max_length=20, choices=EvidenceKind.choices, default=EvidenceKind.DISK_IMAGE)
    fmt = models.CharField("format", max_length=10, choices=EvidenceFormat.choices, blank=True)
    description = models.TextField(blank=True)
    # Store: content-addressed, relative to EVIDENCE_ROOT, set by the ingest worker only.
    store_dir = models.CharField(max_length=200, blank=True)
    original_filename = models.CharField(max_length=300, blank=True)
    container_size = models.BigIntegerField(null=True, blank=True)
    media_size = models.BigIntegerField(null=True, blank=True)
    sector_size = models.IntegerField(default=512)
    # Source device / acquisition metadata (as declared by the acquiring examiner)
    source_make = models.CharField(max_length=100, blank=True)
    source_model = models.CharField(max_length=100, blank=True)
    source_serial = models.CharField(max_length=100, blank=True)
    acquired_by = models.CharField(max_length=150, blank=True)
    acquired_at = models.DateTimeField(null=True, blank=True)
    acquisition_tool = models.CharField(max_length=150, blank=True)
    acquisition_method = models.CharField(max_length=200, blank=True, help_text="e.g. hardware write-blocker + ewfacquire")
    acquisition_notes = models.TextField(blank=True)
    declared_md5 = models.CharField(max_length=32, blank=True)
    declared_sha1 = models.CharField(max_length=40, blank=True)
    declared_sha256 = models.CharField(max_length=64, blank=True)
    container_metadata = models.JSONField(default=dict, blank=True, help_text="Metadata embedded in the container (EWF header)")
    is_synthetic = models.BooleanField(default=False, help_text="Synthetic evidence generated for training/demonstration")
    integrity_status = models.CharField(max_length=12, choices=IntegrityStatus.choices, default=IntegrityStatus.PENDING)
    registered_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+")
    analysis_status = models.CharField(max_length=20, default="NOT_STARTED")

    class Meta:
        ordering = ["evidence_number"]

    def __str__(self):
        return f"{self.evidence_number} {self.label}"

    def segment_paths(self):
        root = settings.EVIDENCE_ROOT / self.store_dir
        return [str(root / s.filename) for s in self.segments.order_by("index")]


class EvidenceSegment(UUIDModel):
    evidence = models.ForeignKey(EvidenceItem, on_delete=models.CASCADE, related_name="segments")
    index = models.IntegerField()
    filename = models.CharField(max_length=200)
    size = models.BigIntegerField()
    sha256 = models.CharField(max_length=64)

    class Meta:
        ordering = ["index"]
        unique_together = [("evidence", "index")]


class HashPhase(models.TextChoices):
    INGEST = "INGEST", "At ingest"
    PRE_ANALYSIS = "PRE_ANALYSIS", "Before analysis"
    POST_ANALYSIS = "POST_ANALYSIS", "After analysis"
    MANUAL = "MANUAL", "Manual verification"


class HashScope(models.TextChoices):
    CONTAINER = "CONTAINER", "Container files (as stored)"
    MEDIA = "MEDIA", "Decoded media stream"


class HashRecord(TimestampedModel):
    evidence = models.ForeignKey(EvidenceItem, on_delete=models.CASCADE, related_name="hashes")
    phase = models.CharField(max_length=20, choices=HashPhase.choices)
    scope = models.CharField(max_length=10, choices=HashScope.choices)
    md5 = models.CharField(max_length=32)
    sha1 = models.CharField(max_length=40)
    sha256 = models.CharField(max_length=64)
    bytes_hashed = models.BigIntegerField()
    duration_seconds = models.FloatField(null=True)
    computed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT, related_name="+")
    job = models.ForeignKey("analysis.ProcessingJob", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    reference = models.CharField(max_length=120, blank=True, help_text="What this hash was compared to")
    matches_reference = models.BooleanField(null=True)
    tool = models.CharField(max_length=120, default="")

    class Meta:
        ordering = ["created_at"]


class CustodyAction(models.TextChoices):
    ACQUIRED = "ACQUIRED", "Acquired"
    REGISTERED = "REGISTERED", "Registered"
    INGESTED = "INGESTED", "Ingested into evidence store"
    VERIFIED = "VERIFIED", "Integrity verified"
    TRANSFERRED = "TRANSFERRED", "Transferred"
    CHECKED_OUT = "CHECKED_OUT", "Checked out"
    RETURNED = "RETURNED", "Returned"
    SEALED = "SEALED", "Sealed"
    RELEASED = "RELEASED", "Released / disposed"
    ANALYSED = "ANALYSED", "Analysed (read-only)"
    EXPORTED = "EXPORTED", "Item exported from evidence"


class CustodyEvent(UUIDModel):
    """Append-only (DB trigger), hash-chained per evidence item."""

    evidence = models.ForeignKey(EvidenceItem, on_delete=models.PROTECT, related_name="custody")
    seq = models.IntegerField()
    action = models.CharField(max_length=20, choices=CustodyAction.choices)
    occurred_at = models.DateTimeField()
    from_party = models.CharField(max_length=200, blank=True)
    to_party = models.CharField(max_length=200, blank=True)
    location = models.CharField(max_length=200, blank=True)
    purpose = models.CharField(max_length=300, blank=True)
    notes = models.TextField(blank=True)
    recorded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT, related_name="+")
    recorded_at = models.DateTimeField(auto_now_add=True)
    prev_hash = models.CharField(max_length=64)
    entry_hash = models.CharField(max_length=64)

    class Meta:
        ordering = ["evidence", "seq"]
        unique_together = [("evidence", "seq")]
