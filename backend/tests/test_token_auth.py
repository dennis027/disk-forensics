"""Token mode (DFIR_AUTH_MODE=token): the cross-site deployment (GitHub Pages + Render)."""

from datetime import timedelta

import pytest
from django.utils import timezone
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db

@pytest.fixture
def token_mode(settings, monkeypatch):
    """What DFIR_AUTH_MODE=token sets up at start-up. DRF views read their authentication
    classes when the module is imported, so the test swaps the class attribute directly."""
    from rest_framework.views import APIView

    from apps.accounts.tokens import ExpiringTokenAuthentication

    settings.AUTH_MODE = "token"
    monkeypatch.setattr(APIView, "authentication_classes", [ExpiringTokenAuthentication])


def login(c, username="analyst"):
    r = c.post("/api/auth/login/", {"username": username, "password": f"pw-{username}-123!"}, format="json")
    assert r.status_code == 200, r.content
    return r.data["token"]


def test_login_returns_token_and_no_session_cookie(users, token_mode):
    c = APIClient()
    token = login(c)
    assert len(token) == 40
    assert "sessionid" not in c.cookies
    assert APIClient().get("/api/auth/me/", HTTP_AUTHORIZATION=f"Bearer {token}").data["role"] == "ANALYST"


def test_missing_or_wrong_token_is_rejected(users, token_mode):
    assert APIClient().get("/api/cases/").status_code == 401
    assert APIClient().get("/api/cases/", HTTP_AUTHORIZATION="Bearer " + "0" * 40).status_code == 401


def test_logout_revokes_token(users, token_mode):
    token = login(APIClient())
    c = APIClient(HTTP_AUTHORIZATION=f"Bearer {token}")
    assert c.post("/api/auth/logout/").status_code == 204
    assert c.get("/api/auth/me/").status_code == 401


def test_new_login_replaces_old_token(users, token_mode):
    first = login(APIClient())
    second = login(APIClient())
    assert first != second
    assert APIClient().get("/api/auth/me/", HTTP_AUTHORIZATION=f"Bearer {first}").status_code == 401


def test_token_expires(users, token_mode, settings):
    token = login(APIClient())
    Token.objects.filter(key=token).update(created=timezone.now() - timedelta(seconds=settings.TOKEN_TTL_SECONDS + 1))
    r = APIClient().get("/api/auth/me/", HTTP_AUTHORIZATION=f"Bearer {token}")
    assert r.status_code == 401
    assert "credentials" in str(r.data).lower()   # the SPA's "session expired" signal
    assert not Token.objects.filter(key=token).exists()


def test_case_membership_still_applies(users, token_mode):
    """Token auth changes how users prove who they are, not what they may see."""
    token = login(APIClient(), "analyst")
    assert APIClient().get("/api/cases/", HTTP_AUTHORIZATION=f"Bearer {token}").data["count"] == 0
