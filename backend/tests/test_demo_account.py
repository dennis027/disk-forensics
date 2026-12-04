"""The shared public demo account: an analyst on the demo case, nothing more."""

import pytest
from rest_framework.test import APIClient

from apps.accounts.demo import ensure_demo_account
from apps.accounts.models import Role, User
from apps.cases.models import Case, CaseMembership, CaseRole

from .conftest import client_for

pytestmark = pytest.mark.django_db


@pytest.fixture
def demo_env(settings):
    settings.DEMO_USERNAME = "demo"
    settings.DEMO_PASSWORD = "explore-the-evidence"
    return settings


@pytest.fixture
def demo_case(users):
    lead = users["LEAD"]
    case = Case.objects.create(case_number="DFIR-2026-001", title="Demo", is_demo=True, lead=lead, created_by=lead)
    CaseMembership.objects.create(case=case, user=lead, case_role=CaseRole.LEAD, added_by=lead)
    return case


def test_off_unless_configured(settings):
    settings.DEMO_USERNAME, settings.DEMO_PASSWORD = "", ""
    assert ensure_demo_account() is None
    assert not User.objects.filter(username="demo").exists()


def test_analyst_on_demo_case_only(demo_env, demo_case, case):
    ensure_demo_account()
    u = User.objects.get(username="demo")
    assert u.role == Role.ANALYST and not u.is_superuser and not u.is_staff
    assert u.check_password("explore-the-evidence")
    assert CaseMembership.objects.get(case=demo_case, user=u).case_role == CaseRole.ANALYST
    assert not CaseMembership.objects.filter(case=case, user=u).exists()


def test_idempotent_and_password_follows_env(demo_env, demo_case):
    ensure_demo_account()
    ensure_demo_account()
    assert User.objects.filter(username="demo").count() == 1
    assert CaseMembership.objects.filter(case=demo_case, user__username="demo").count() == 1
    demo_env.DEMO_PASSWORD = "rotated-password"
    ensure_demo_account()
    assert User.objects.get(username="demo").check_password("rotated-password")


def test_demo_cannot_edit_profile_or_open_cases(demo_env, demo_case):
    ensure_demo_account()
    c = client_for(User.objects.get(username="demo"))
    assert c.patch("/api/auth/me/", {"full_name": "someone else"}, format="json").status_code == 403
    assert c.post("/api/cases/", {"case_number": "X-1", "title": "x"}, format="json").status_code == 403
    assert c.get(f"/api/cases/{demo_case.id}/").status_code == 200


def test_demo_can_sign_in(demo_env, demo_case):
    ensure_demo_account()
    r = APIClient().post("/api/auth/login/", {"username": "demo", "password": "explore-the-evidence"}, format="json")
    assert r.status_code == 200
