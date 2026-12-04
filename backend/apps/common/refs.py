"""Typed references to evidence-derived objects, and source locators.

{"type": "fsentry", "id": 123} resolves to an object only if it belongs to
the given case, so references can never cross case boundaries.
"""

from django.contrib.contenttypes.models import ContentType
from rest_framework.exceptions import ValidationError


def _models():
    from apps.analysis.models import Artifact, FsEntry, RecoveredItem, SuspiciousResult, TimelineEvent, Volume
    from apps.evidence.models import EvidenceItem

    return {
        "fsentry": FsEntry, "artifact": Artifact, "timelineevent": TimelineEvent, "recovereditem": RecoveredItem,
        "suspiciousresult": SuspiciousResult, "evidenceitem": EvidenceItem, "volume": Volume,
    }


def model_for(type_name: str):
    m = _models().get(type_name)
    if m is None:
        raise ValidationError({"type": f"unknown reference type '{type_name}'"})
    return m


def case_id_of(obj):
    if hasattr(obj, "case_id"):
        return obj.case_id
    if hasattr(obj, "evidence"):
        return obj.evidence.case_id
    return None


def resolve(case, type_name: str, obj_id):
    m = model_for(type_name)
    try:
        obj = m.objects.get(pk=obj_id)
    except (m.DoesNotExist, ValueError, Exception):
        raise ValidationError({"id": "referenced object not found"})
    if str(case_id_of(obj)) != str(case.id):
        raise ValidationError({"id": "referenced object not found"})
    return obj


def content_type_for(type_name):
    return ContentType.objects.get_for_model(model_for(type_name))


def type_name_of(obj):
    for k, m in _models().items():
        if isinstance(obj, m):
            return k
    return obj.__class__.__name__.lower()


def describe(obj) -> dict:
    """Human label + source locator + frontend route for any referenced object."""
    if obj is None:
        return {"type": None, "label": "(deleted reference)"}
    t = type_name_of(obj)
    d = {"type": t, "id": str(obj.pk)}
    if t == "fsentry":
        d.update(label=obj.path, evidence=obj.evidence.evidence_number, evidence_id=str(obj.evidence_id),
                 locator={"evidence": obj.evidence.evidence_number, "volume": obj.volume.index, "meta_addr": obj.meta_addr,
                          "path": obj.path, "image_offset": obj.first_offset, "sha256": obj.sha256 or None,
                          "deleted": obj.deleted},
                 route=f"/cases/{obj.case_id}/filesystem?entry={obj.pk}")
    elif t == "artifact":
        d.update(label=obj.summary[:200], evidence=obj.evidence.evidence_number, evidence_id=str(obj.evidence_id),
                 locator={**obj.locator, "artifact_type": obj.artifact_type, "parser": obj.source.parser,
                          "parser_version": obj.source.parser_version},
                 route=f"/cases/{obj.case_id}/artifacts?artifact={obj.pk}")
    elif t == "timelineevent":
        d.update(label=f"{obj.ts.isoformat()} {obj.description[:160]}", evidence=obj.evidence.evidence_number,
                 evidence_id=str(obj.evidence_id),
                 locator={"ts_utc": obj.ts.isoformat(), "ts_original": obj.ts_original, "kind": obj.ts_kind,
                          "source_type": obj.source_type, "artifact_id": obj.artifact_id, "fs_entry_id": obj.fs_entry_id},
                 route=f"/cases/{obj.case_id}/timeline?event={obj.pk}")
    elif t == "recovereditem":
        d.update(label=f"{obj.name} ({obj.get_method_display()})", evidence=obj.evidence.evidence_number,
                 evidence_id=str(obj.evidence_id),
                 locator={"image_offset": obj.image_offset, "length": obj.length, "method": obj.method,
                          "sha256": obj.sha256, "original_path": obj.original_path or None},
                 route=f"/cases/{obj.case_id}/recovery?item={obj.pk}")
    elif t == "suspiciousresult":
        d.update(label=f"{obj.path} (score {obj.score})", evidence=obj.evidence.evidence_number,
                 evidence_id=str(obj.evidence_id), locator={"path": obj.path, "sha256": obj.sha256},
                 route=f"/cases/{obj.case_id}/suspicious?result={obj.pk}")
    elif t == "evidenceitem":
        d.update(label=str(obj), evidence=obj.evidence_number, evidence_id=str(obj.pk), locator={},
                 route=f"/cases/{obj.case_id}/evidence/{obj.pk}")
    elif t == "volume":
        d.update(label=str(obj), evidence=obj.evidence.evidence_number, evidence_id=str(obj.evidence_id),
                 locator={"start_sector": obj.start_sector}, route=f"/cases/{obj.evidence.case_id}/volumes")
    return d
