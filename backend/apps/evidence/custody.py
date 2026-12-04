"""Hash-chained chain-of-custody records (per evidence item)."""

import hashlib

from django.db import transaction
from django.utils import timezone

from apps.audit.service import canonical_json

from .models import CustodyEvent, EvidenceItem

GENESIS = "0" * 64


def _payload(e: CustodyEvent) -> dict:
    return {"evidence": str(e.evidence_id), "seq": e.seq, "action": e.action, "occurred_at": e.occurred_at.isoformat(),
            "from": e.from_party, "to": e.to_party, "location": e.location, "purpose": e.purpose, "notes": e.notes,
            "recorded_by": e.recorded_by_id}


def add_event(evidence: EvidenceItem, action: str, user=None, occurred_at=None, **fields) -> CustodyEvent:
    with transaction.atomic():
        EvidenceItem.objects.select_for_update().filter(pk=evidence.pk).first()
        last = CustodyEvent.objects.filter(evidence=evidence).order_by("-seq").first()
        e = CustodyEvent(evidence=evidence, seq=(last.seq + 1) if last else 1, action=action,
                         occurred_at=occurred_at or timezone.now(), recorded_by=user if getattr(user, "is_authenticated", False) else None,
                         prev_hash=last.entry_hash if last else GENESIS,
                         **{k: (v or "") for k, v in fields.items()})
        e.entry_hash = hashlib.sha256((e.prev_hash + canonical_json(_payload(e))).encode()).hexdigest()
        e.save()
    return e


def verify(evidence: EvidenceItem) -> dict:
    prev = GENESIS
    for e in CustodyEvent.objects.filter(evidence=evidence).order_by("seq"):
        if e.prev_hash != prev or e.entry_hash != hashlib.sha256((prev + canonical_json(_payload(e))).encode()).hexdigest():
            return {"valid": False, "broken_at_seq": e.seq}
        prev = e.entry_hash
    return {"valid": True, "head": prev}
