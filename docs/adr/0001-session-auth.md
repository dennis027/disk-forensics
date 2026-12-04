# ADR 0001: Session cookies + CSRF, not JWT

**Status:** accepted

The UI and API share an origin behind nginx. Django sessions with an HttpOnly,
Secure, SameSite=Strict cookie mean no token is ever readable by JavaScript. That
matters in an application that displays attacker-controlled strings extracted from
evidence. Logout and deactivation take effect at once on the server, and the
WebSocket authenticates with the same session. JWT would add refresh-token storage
and revocation work without any benefit for a same-origin, single-lab deployment.
