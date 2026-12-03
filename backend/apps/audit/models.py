from django.conf import settings
from django.db import models

GENESIS_HASH = "0" * 64


class AuditEntry(models.Model):
    """Append-only, hash-chained audit record. UPDATE/DELETE are blocked by a
    database trigger (see migration 0002); entry_hash = SHA-256(prev_hash || canonical JSON)."""

    seq = models.BigAutoField(primary_key=True)
    timestamp = models.DateTimeField(db_index=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT, related_name="+")
    actor_name = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=80, db_index=True)
    object_type = models.CharField(max_length=80, blank=True)
    object_id = models.CharField(max_length=64, blank=True, db_index=True)
    object_repr = models.CharField(max_length=300, blank=True)
    case_id = models.UUIDField(null=True, blank=True, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    details = models.JSONField(default=dict, blank=True)
    prev_hash = models.CharField(max_length=64)
    entry_hash = models.CharField(max_length=64, unique=True)

    class Meta:
        ordering = ["seq"]

    def canonical(self) -> dict:
        return {
            "seq": self.seq, "timestamp": self.timestamp.isoformat(), "actor_id": self.actor_id,
            "actor_name": self.actor_name, "action": self.action, "object_type": self.object_type,
            "object_id": self.object_id, "object_repr": self.object_repr,
            "case_id": str(self.case_id) if self.case_id else None, "ip_address": self.ip_address,
            "details": self.details,
        }
