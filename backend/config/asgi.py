import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

from django.core.asgi import get_asgi_application  # noqa: E402

django_asgi = get_asgi_application()

from channels.auth import AuthMiddlewareStack  # noqa: E402
from channels.routing import ProtocolTypeRouter, URLRouter  # noqa: E402
from channels.security.websocket import AllowedHostsOriginValidator, OriginValidator  # noqa: E402
from django.conf import settings  # noqa: E402

from apps.accounts.ws_auth import TokenSubprotocolMiddleware  # noqa: E402
from apps.analysis.consumers import websocket_urlpatterns  # noqa: E402

if settings.AUTH_MODE == "token":
    # The SPA lives on another origin (GitHub Pages): accept exactly the configured origins.
    websocket = OriginValidator(TokenSubprotocolMiddleware(URLRouter(websocket_urlpatterns)), settings.CORS_ALLOWED_ORIGINS)
else:
    websocket = AllowedHostsOriginValidator(AuthMiddlewareStack(URLRouter(websocket_urlpatterns)))

application = ProtocolTypeRouter({"http": django_asgi, "websocket": websocket})

if settings.INPROCESS_TASKS:
    from config.inprocess import run_boot_tasks, start_periodic_tasks  # noqa: E402

    start_periodic_tasks()
    # Boot housekeeping (demo load/restore) queues jobs, so it must run in this process,
    # where the task thread lives, not in a separate manage.py process.
    run_boot_tasks()
