"""Record and verify the tamper-evident audit chain."""

import hashlib
import json
import uuid

from django.db import connection, transaction
from django.utils import timezone

from .models import GENESIS_HASH, AuditEntry

LOCK_KEY = 7_311_001  # pg advisory-lock key serialising chain appends


def _json_default(o):
    if isinstance(o, uuid.UUID):
        return str(o)
    if hasattr(o, "isoformat"):
        return o.isoformat()
    return str(o)


def canonical_json(d: dict) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), default=_json_default, ensure_ascii=False)


def compute_hash(prev_hash: str, payload: dict) -> str:
    return hashlib.sha256((prev_hash + canonical_json(payload)).encode("utf-8")).hexdigest()


def _client_ip(request):
    if request is None:
        return None
    fwd = request.META.get("HTTP_X_REAL_IP") or request.META.get("REMOTE_ADDR")
    return fwd or None


def record(actor, action: str, obj=None, case=None, details: dict | None = None, request=None) -> AuditEntry:
    """Append an audit entry. Safe to call inside or outside a transaction."""
    actor = actor if (actor is not None and getattr(actor, "is_authenticated", False)) else None
    case_id = None
    if case is not None:
        case_id = getattr(case, "id", case)
    elif obj is not None:
        case_id = getattr(obj, "case_id", None) or (obj.id if obj.__class__.__name__ == "Case" else None)
    details = json.loads(canonical_json(details or {}))
    with transaction.atomic():
        with connection.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", [LOCK_KEY])
        last = AuditEntry.objects.order_by("-seq").only("entry_hash").first()
        prev = last.entry_hash if last else GENESIS_HASH
        entry = AuditEntry(
            timestamp=timezone.now(), actor=actor, actor_name=getattr(actor, "username", "") or "system",
            action=action, object_type=obj.__class__.__name__ if obj is not None else "",
            object_id=str(getattr(obj, "pk", "")) if obj is not None else "",
            object_repr=str(obj)[:300] if obj is not None else "", case_id=case_id,
            ip_address=_client_ip(request), details=details, prev_hash=prev, entry_hash="pending-" + uuid.uuid4().hex[:56],
        )
        entry.save()  # assigns seq
        entry.entry_hash = compute_hash(prev, entry.canonical())
        # The trigger allows exactly one transition: the placeholder hash → final hash, in the same transaction.
        AuditEntry.objects.filter(seq=entry.seq).update(entry_hash=entry.entry_hash)
    return entry


def verify_chain(limit: int | None = None) -> dict:
    prev = GENESIS_HASH
    checked = 0
    for e in AuditEntry.objects.order_by("seq").iterator(chunk_size=2000):
        expected = compute_hash(prev, e.canonical())
        if e.prev_hash != prev or e.entry_hash != expected:
            return {"valid": False, "checked": checked, "broken_at_seq": e.seq,
                    "reason": "prev_hash mismatch" if e.prev_hash != prev else "entry content does not match its hash"}
        prev = e.entry_hash
        checked += 1
        if limit and checked >= limit:
            break
    return {"valid": True, "checked": checked, "head_hash": prev}
