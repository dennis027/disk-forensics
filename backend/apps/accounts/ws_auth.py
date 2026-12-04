"""WebSocket authentication for token mode.

Browsers cannot set an Authorization header on a WebSocket. The SPA sends the token as the
second of two subprotocols, ["dfir-token", "<token>"], which keeps it out of the URL (and so
out of access logs). The consumer answers with the "dfir-token" subprotocol only.
"""

from channels.db import database_sync_to_async
from channels.middleware import BaseMiddleware
from django.contrib.auth.models import AnonymousUser

SUBPROTOCOL = "dfir-token"


@database_sync_to_async
def _user(key):
    from .tokens import user_for_token

    return user_for_token(key) or AnonymousUser()


class TokenSubprotocolMiddleware(BaseMiddleware):
    async def __call__(self, scope, receive, send):
        protocols = scope.get("subprotocols") or []
        scope = dict(scope)
        if len(protocols) >= 2 and protocols[0] == SUBPROTOCOL:
            scope["user"] = await _user(protocols[1])
        else:
            scope["user"] = AnonymousUser()
        return await super().__call__(scope, receive, send)
