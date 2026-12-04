"""Bearer tokens for the cross-site deployment (DFIR_AUTH_MODE=token).

The SPA on GitHub Pages cannot use the session cookie: it would be a third-party cookie,
which Brave and Safari block. Instead the API issues an opaque token at login. Tokens
expire DFIR_TOKEN_TTL_SECONDS after they are issued (8 hours, the same as a session) and
are deleted at logout. The same token authenticates the job WebSocket via a subprotocol.
"""

from datetime import timedelta

from django.conf import settings
from django.utils import timezone
from rest_framework import exceptions
from rest_framework.authentication import TokenAuthentication
from rest_framework.authtoken.models import Token


def issue_token(user) -> str:
    """One active token per user: logging in again replaces the previous one."""
    Token.objects.filter(user=user).delete()
    return Token.objects.create(user=user).key


def revoke_token(user) -> None:
    Token.objects.filter(user=user).delete()


def user_for_token(key: str):
    """The active user for a token key, or None if it is unknown or expired."""
    try:
        token = Token.objects.select_related("user").get(key=key)
    except (Token.DoesNotExist, ValueError):
        return None
    if timezone.now() - token.created > timedelta(seconds=settings.TOKEN_TTL_SECONDS) or not token.user.is_active:
        token.delete()
        return None
    return token.user


class ExpiringTokenAuthentication(TokenAuthentication):
    keyword = "Bearer"

    def authenticate_credentials(self, key):
        user = user_for_token(key)
        if user is None:
            # Same wording as DRF's own message, which the SPA treats as "session expired".
            raise exceptions.AuthenticationFailed("Invalid or expired credentials.")
        return (user, None)
