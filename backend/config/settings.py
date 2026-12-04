"""Django settings. All secrets and deployment values come from the environment."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def env(key, default=None, required=False):
    v = os.environ.get(key, default)
    if required and not v:
        raise RuntimeError(f"environment variable {key} is required")
    return v


def env_bool(key, default=False):
    return str(os.environ.get(key, str(default))).lower() in ("1", "true", "yes", "on")


DEBUG = env_bool("DJANGO_DEBUG", False)
SECRET_KEY = env("DJANGO_SECRET_KEY", "insecure-test-key" if env_bool("DFIR_TESTING") else None, required=True)
ALLOWED_HOSTS = [h.strip() for h in env("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]
CSRF_TRUSTED_ORIGINS = [o.strip() for o in env("DJANGO_CSRF_TRUSTED_ORIGINS", "https://localhost:8443").split(",") if o.strip()]

# ---------------------------------------------------------------- deployment mode
# "session" (default): the SPA is served from the same origin (nginx) and uses an HttpOnly,
#   SameSite=Strict session cookie with CSRF protection.
# "token": the SPA is on another site (GitHub Pages). Browsers block third-party cookies, so the
#   API issues an expiring bearer token at login instead. See docs/deploy-render.md.
AUTH_MODE = env("DFIR_AUTH_MODE", "session")
# Shared public demo account (hosted demo): see apps/accounts/demo.py. Off unless both are set.
DEMO_USERNAME = env("DFIR_DEMO_USERNAME", "")
DEMO_PASSWORD = env("DFIR_DEMO_PASSWORD", "")
if AUTH_MODE not in ("session", "token"):
    raise RuntimeError("DFIR_AUTH_MODE must be 'session' or 'token'")
TOKEN_TTL_SECONDS = int(env("DFIR_TOKEN_TTL_SECONDS", str(8 * 3600)))
# Origins allowed to call the API cross-site and to open the job WebSocket (comma-separated).
CORS_ALLOWED_ORIGINS = [o.strip() for o in env("CORS_ALLOWED_ORIGINS", "").split(",") if o.strip()]
CORS_EXPOSE_HEADERS = ["Content-Disposition"]
CORS_ALLOW_CREDENTIALS = False
# Single-container hosting (Render): run Celery tasks on a background thread inside the API
# process instead of separate workers, with no Redis. Off for the Docker Compose stack.
INPROCESS_TASKS = env_bool("DFIR_INPROCESS_TASKS", False)

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.staticfiles",
    "django.contrib.postgres",
    "rest_framework",
    "rest_framework.authtoken",
    "corsheaders",
    "django_filters",
    "drf_spectacular",
    "channels",
    "apps.accounts",
    "apps.audit",
    "apps.cases",
    "apps.evidence",
    "apps.analysis",
    "apps.reporting",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    *(["corsheaders.middleware.CorsMiddleware"] if CORS_ALLOWED_ORIGINS else []),
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
ASGI_APPLICATION = "config.asgi.application"
WSGI_APPLICATION = None
AUTH_USER_MODEL = "accounts.User"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": ["django.template.context_processors.request"]},
}]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": env("POSTGRES_DB", "dfir"),
        "USER": env("POSTGRES_USER", "dfir"),
        "PASSWORD": env("POSTGRES_PASSWORD", ""),
        "HOST": env("POSTGRES_HOST", "postgres"),
        "PORT": env("POSTGRES_PORT", "5432"),
        "CONN_MAX_AGE": 60,
    }
}
# A single DATABASE_URL (e.g. Neon) overrides the POSTGRES_* variables.
if env("DATABASE_URL"):
    from urllib.parse import parse_qsl, unquote, urlparse

    _u = urlparse(env("DATABASE_URL"))
    DATABASES["default"].update({
        "NAME": unquote(_u.path.lstrip("/")), "USER": unquote(_u.username or ""), "PASSWORD": unquote(_u.password or ""),
        "HOST": _u.hostname or "", "PORT": str(_u.port or 5432),
        # Serverless Postgres suspends idle computes: check pooled connections before reuse.
        "CONN_HEALTH_CHECKS": True,
        "OPTIONS": {k: v for k, v in parse_qsl(_u.query) if k in ("sslmode", "channel_binding", "options")},
    })
    # Neon's pooler (-pooler host) runs PgBouncer in transaction mode, which cannot hold
    # server-side cursors open; the pipeline streams large querysets with .iterator().
    if "-pooler" in DATABASES["default"]["HOST"]:
        DATABASES["default"]["DISABLE_SERVER_SIDE_CURSORS"] = True

REDIS_URL = env("REDIS_URL", "redis://redis:6379/0")
CHANNEL_LAYERS = {"default": {"BACKEND": "channels_redis.core.RedisChannelLayer",
                              "CONFIG": {"hosts": [env("CHANNELS_REDIS_URL", "redis://redis:6379/1")]}}}
if env_bool("DFIR_TESTING") or INPROCESS_TASKS:
    # One process: the in-memory layer reaches every WebSocket the process serves.
    CHANNEL_LAYERS = {"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}}

CELERY_BROKER_URL = REDIS_URL
CELERY_RESULT_BACKEND = None
CELERY_TASK_ACKS_LATE = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_TASK_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_ALWAYS_EAGER = env_bool("CELERY_TASK_ALWAYS_EAGER", False)
CELERY_TASK_EAGER_PROPAGATES = True
CELERY_TASK_ROUTES = {
    "apps.evidence.tasks.ingest_*": {"queue": "ingest"},
    "apps.evidence.tasks.*": {"queue": "forensic"},
    "apps.analysis.tasks.*": {"queue": "forensic"},
    "apps.analysis.enrich.*": {"queue": "enrich"},
    "apps.reporting.tasks.cleanup_scratch": {"queue": "forensic"},
    "apps.reporting.tasks.*": {"queue": "default"},
    "apps.audit.tasks.*": {"queue": "default"},
}
CELERY_BEAT_SCHEDULE = {
    "verify-audit-chain": {"task": "apps.audit.tasks.verify_chain_task", "schedule": 3600.0},
    "cleanup-scratch": {"task": "apps.reporting.tasks.cleanup_scratch", "schedule": 6 * 3600.0},
}

# ---------------------------------------------------------------- storage
EVIDENCE_ROOT = Path(env("EVIDENCE_ROOT", "/data/evidence"))      # read-only except for the ingest worker
INCOMING_ROOT = Path(env("INCOMING_ROOT", "/data/incoming"))      # uploads land here before ingest
IMPORT_ROOT = Path(env("IMPORT_ROOT", "/data/import"))            # operator drop folder (read-only)
DERIVED_ROOT = Path(env("DERIVED_ROOT", "/data/derived"))         # exports, carved files, reports
SCRATCH_ROOT = Path(env("SCRATCH_ROOT", "/scratch"))              # per-task temp (tmpfs)
DEMO_ROOT = Path(env("DEMO_ROOT", "/app/demo"))

MAX_UPLOAD_BYTES = int(env("MAX_UPLOAD_BYTES", str(20 * 1024**3)))
MAX_EXPORT_BYTES = int(env("MAX_EXPORT_BYTES", str(2 * 1024**3)))
MAX_HEX_READ = 64 * 1024
DATA_UPLOAD_MAX_MEMORY_SIZE = 10 * 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024
FILE_UPLOAD_TEMP_DIR = str(INCOMING_ROOT / "tmp") if INCOMING_ROOT.exists() else None
FILE_UPLOAD_PERMISSIONS = 0o440

VIRUSTOTAL_API_KEY = env("VT_API_KEY", "")

# ---------------------------------------------------------------- security
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Strict"
SESSION_COOKIE_SECURE = not env_bool("DFIR_INSECURE_COOKIES", False)
SESSION_COOKIE_AGE = 8 * 3600
CSRF_COOKIE_SAMESITE = "Strict"
CSRF_COOKIE_SECURE = SESSION_COOKIE_SECURE
CSRF_COOKIE_HTTPONLY = False  # the SPA reads it to send X-CSRFToken
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
]

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": (["apps.accounts.tokens.ExpiringTokenAuthentication"] if AUTH_MODE == "token"
                                       else ["rest_framework.authentication.SessionAuthentication"]),
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_FILTER_BACKENDS": ["django_filters.rest_framework.DjangoFilterBackend",
                                "rest_framework.filters.OrderingFilter", "rest_framework.filters.SearchFilter"],
    "DEFAULT_PAGINATION_CLASS": "apps.common.pagination.DefaultPagination",
    "PAGE_SIZE": 100,
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_THROTTLE_CLASSES": ["rest_framework.throttling.UserRateThrottle", "rest_framework.throttling.AnonRateThrottle"],
    "DEFAULT_THROTTLE_RATES": {"user": "2000/min", "anon": "30/min", "login": "10/min"},
    "EXCEPTION_HANDLER": "apps.common.errors.exception_handler",
    # Views such as timeline/export read ?format= themselves (csv/json). Left on, DRF treats it
    # as a renderer override and answers 404 for "csv".
    "URL_FORMAT_OVERRIDE": None,
}
SPECTACULAR_SETTINGS = {
    "TITLE": "DFIR Evidence Platform API",
    "DESCRIPTION": "Forensic case management, evidence integrity, disk analysis, recovery, artifacts, timeline and reporting.",
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "COMPONENT_SPLIT_REQUEST": True,
}

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = False
USE_TZ = True
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "root": {"handlers": ["console"], "level": env("LOG_LEVEL", "INFO")},
}
