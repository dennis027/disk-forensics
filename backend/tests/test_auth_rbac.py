import pytest
from rest_framework.test import APIClient

from tests.conftest import client_for

pytestmark = pytest.mark.django_db


def test_login_logout_and_audit(users):
    from apps.audit.models import AuditEntry

    c = APIClient(enforce_csrf_checks=True)
    r = c.get("/api/auth/csrf/")
    token = c.cookies["csrftoken"].value
    r = c.post("/api/auth/login/", {"username": "analyst", "password": "wrong"}, format="json", HTTP_X_CSRFTOKEN=token)
    assert r.status_code in (400, 401, 403)
    r = c.post("/api/auth/login/", {"username": "analyst", "password": "pw-analyst-123!"}, format="json",
               HTTP_X_CSRFTOKEN=token)
    assert r.status_code == 200, r.content
    assert c.get("/api/auth/me/").data["role"] == "ANALYST"
    actions = set(AuditEntry.objects.values_list("action", flat=True))
    assert any("login" in a and "fail" in a for a in actions)
    assert any("login" in a and "fail" not in a for a in actions)


def test_unauthenticated_is_rejected():
    assert APIClient().get("/api/cases/").status_code in (401, 403)


def test_only_lead_or_admin_opens_cases(users):
    for role, expected in [("ANALYST", 403), ("AUDITOR", 403), ("LEAD", 201), ("FORENSIC_ADMIN", 201)]:
        r = client_for(users[role]).post("/api/cases/", {"case_number": f"C-{role}", "title": "x"}, format="json")
        assert r.status_code == expected, (role, r.content)


def test_non_member_gets_404_not_403(case, users, make_user):
    outsider = make_user("outsider", role="LEAD")
    c = client_for(outsider)
    assert c.get(f"/api/cases/{case.id}/").status_code == 404
    assert c.get("/api/cases/").data["count"] == 0
    assert c.get(f"/api/findings/?case={case.id}").status_code in (200, 404)
    if c.get(f"/api/findings/?case={case.id}").status_code == 200:
        assert c.get(f"/api/findings/?case={case.id}").data["count"] == 0


def test_admin_sees_all_cases(case, users):
    assert client_for(users["SUPER_ADMIN"]).get(f"/api/cases/{case.id}/").status_code == 200


def test_member_analyst_can_annotate_auditor_cannot(case, users, lead_client):
    for u, role in ((users["ANALYST"], "ANALYST"), (users["AUDITOR"], "REVIEWER")):
        assert lead_client.post(f"/api/cases/{case.id}/members/", {"user": u.id, "case_role": role}, format="json").status_code in (200, 201)
    note = {"case": str(case.id), "body": "Observed something"}
    assert client_for(users["ANALYST"]).post("/api/notes/", note, format="json").status_code == 201
    assert client_for(users["AUDITOR"]).post("/api/notes/", note, format="json").status_code == 403
    assert client_for(users["AUDITOR"]).get(f"/api/cases/{case.id}/").status_code == 200


def test_audit_log_visibility(users):
    assert client_for(users["ANALYST"]).get("/api/audit/").status_code == 403
    assert client_for(users["AUDITOR"]).get("/api/audit/").status_code == 200
    assert client_for(users["SUPER_ADMIN"]).get("/api/audit/verify/").data["valid"] is True


def test_finding_requires_references_and_independent_review(case, users, lead_client):
    analyst = users["ANALYST"]
    lead_client.post(f"/api/cases/{case.id}/members/", {"user": analyst.id, "case_role": "ANALYST"}, format="json")
    c = client_for(analyst)
    # an observed fact with no evidence reference is refused
    r = c.post("/api/findings/", {"case": str(case.id), "title": "fact", "nature": "OBSERVED_FACT", "narrative": "x"},
               format="json")
    assert r.status_code == 400
    r = c.post("/api/findings/", {"case": str(case.id), "title": "opinion", "nature": "ANALYST_INTERPRETATION",
                                  "narrative": "I think"}, format="json")
    assert r.status_code == 201, r.content
    fid = r.data["id"]
    assert c.post(f"/api/findings/{fid}/review/", {"decision": "APPROVED"}, format="json").status_code in (400, 403)
    assert lead_client.post(f"/api/findings/{fid}/review/", {"decision": "APPROVED"}, format="json").status_code == 200
