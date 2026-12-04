import json
import shutil
from pathlib import Path

import pytest
from django.conf import settings
from rest_framework.test import APIClient

FIXTURES = Path("/app/fixtures")


@pytest.fixture(autouse=True)
def storage_roots(settings, tmp_path):
    """Fresh evidence/derived/incoming/import roots per test."""
    for name in ("EVIDENCE_ROOT", "INCOMING_ROOT", "IMPORT_ROOT", "DERIVED_ROOT", "SCRATCH_ROOT"):
        p = tmp_path / name.lower()
        p.mkdir()
        setattr(settings, name, p)
    yield
    # Evidence files/dirs are made read-only by ingest; restore write bits so tmp cleanup works.
    for p in (tmp_path / "evidence_root").rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    (tmp_path / "evidence_root").chmod(0o755)


@pytest.fixture
def manifest():
    return json.loads((FIXTURES / "manifest.json").read_text())


@pytest.fixture
def make_user(db, django_user_model):
    def _make(username, role="ANALYST", **kw):
        return django_user_model.objects.create_user(username=username, password="pw-" + username + "-123!", role=role, **kw)
    return _make


@pytest.fixture
def users(make_user):
    return {r: make_user(r.lower(), role=r) for r in ("SUPER_ADMIN", "FORENSIC_ADMIN", "LEAD", "ANALYST", "AUDITOR")}


def client_for(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


@pytest.fixture
def lead_client(users):
    return client_for(users["LEAD"])


@pytest.fixture
def case(lead_client):
    r = lead_client.post("/api/cases/", {"case_number": "T-2026-001", "title": "Test case", "source_timezone": "Europe/Oslo"},
                         format="json")
    assert r.status_code == 201, r.content
    from apps.cases.models import Case

    return Case.objects.get(pk=r.data["id"])


@pytest.fixture
def import_fixture(settings):
    def _imp(name):
        shutil.copy(FIXTURES / name, settings.IMPORT_ROOT / name)
        return name
    return _imp
