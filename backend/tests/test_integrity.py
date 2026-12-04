import pytest
from django.db import DatabaseError, connection, transaction

from apps.audit.models import AuditEntry
from apps.audit.service import record, verify_chain

pytestmark = pytest.mark.django_db


def test_chain_appends_and_verifies(users):
    for i in range(5):
        record(users["ANALYST"], "test.event", details={"i": i})
    res = verify_chain()
    assert res["valid"] and res["checked"] >= 5
    assert not AuditEntry.objects.filter(entry_hash__startswith="pending-").exists()


def test_trigger_blocks_update_and_delete(users):
    e = record(users["ANALYST"], "test.event", details={"x": 1})
    for stmt in (lambda: AuditEntry.objects.filter(seq=e.seq).update(action="tampered"),
                 lambda: AuditEntry.objects.filter(seq=e.seq).update(entry_hash="0" * 64),
                 lambda: AuditEntry.objects.filter(seq=e.seq).delete()):
        with pytest.raises(DatabaseError), transaction.atomic():
            stmt()
    with pytest.raises(DatabaseError), transaction.atomic(), connection.cursor() as cur:
        cur.execute("TRUNCATE audit_auditentry CASCADE")


def test_tampering_with_triggers_disabled_is_detected(users):
    """A DB superuser can bypass triggers; the hash chain still exposes the edit."""
    for i in range(3):
        record(users["ANALYST"], "test.event", details={"i": i})
    victim = AuditEntry.objects.order_by("seq")[1]
    with connection.cursor() as cur:
        # Run the deferred FK checks from the inserts above: ALTER TABLE refuses while they are pending.
        cur.execute("SET CONSTRAINTS ALL IMMEDIATE")
        cur.execute("ALTER TABLE audit_auditentry DISABLE TRIGGER audit_append_only")
        cur.execute("UPDATE audit_auditentry SET details = '{\"i\": 99}' WHERE seq = %s", [victim.seq])
        cur.execute("ALTER TABLE audit_auditentry ENABLE TRIGGER audit_append_only")
    res = verify_chain()
    assert res["valid"] is False and res["broken_at_seq"] == victim.seq


def test_custody_is_append_only(case, users, lead_client, import_fixture):
    from apps.evidence.models import CustodyEvent

    import_fixture("mixed_mbr.E01")
    r = lead_client.post("/api/evidence/", {"case": str(case.id), "label": "disk", "import_paths": ["mixed_mbr.E01"],
                                            "analyze": "false"}, format="json")
    assert r.status_code == 201, r.content
    ev = CustodyEvent.objects.filter(evidence_id=r.data["id"]).first()
    with pytest.raises(DatabaseError), transaction.atomic():
        CustodyEvent.objects.filter(pk=ev.pk).update(notes="rewritten")
    with pytest.raises(DatabaseError), transaction.atomic():
        CustodyEvent.objects.filter(pk=ev.pk).delete()


@pytest.mark.parametrize("bad", ["../etc/passwd.dd", "/etc/shadow.raw", "sub/../../x.E01", ".hidden.E01", "notes.txt"])
def test_import_path_validation(case, lead_client, bad):
    r = lead_client.post("/api/evidence/", {"case": str(case.id), "label": "x", "import_paths": [bad]}, format="json")
    assert r.status_code == 400
