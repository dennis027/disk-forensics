# API

The OpenAPI schema is served at `/api/schema/`, with a browsable version at
`/api/docs/`. Authentication uses a session cookie plus the `X-CSRFToken` header:
`GET /api/auth/csrf/`, then `POST /api/auth/login/`. Every case-scoped list takes
`?case=<uuid>`. For non-members it returns 404.

| Area | Endpoints |
|---|---|
| Auth | `auth/csrf/`, `auth/login/`, `auth/logout/`, `auth/me/` (GET/PATCH), `users/` (admin), `users/directory/` |
| Cases | `cases/`, `cases/{id}/status/`, `cases/{id}/members/` |
| Evidence | `evidence/` (multipart `files` or JSON `import_paths`), `evidence/{id}/verify/`, `/analyze/` (`{stage?}`), `/hashes/`, `/custody/` (GET/POST), `/bytes/?offset&length` (≤64 KiB), `import-sources/` |
| Analysis | `volumes/`, `fs-entries/` (+ `tree/`, `{id}/content/`, `{id}/download/`), `recovered/` (+ `content/`, `preview/`, `download/`), `artifact-sources/`, `artifacts/` (+ `types/`), `timeline/` (+ `histogram/`, `export/`, `{id}/related/`), `suspicious/` (+ `verdict/`, `reputation/`), `correlations/`, `dashboard/`, `jobs/`, `searches/` (+ `{id}/hits/`), `yara-rules/` (+ `test/`) |
| Case work | `findings/` (+ `{id}/review/`), `notes/`, `tags/`, `tagged-items/`, `bookmarks/` |
| Reports | `reports/` (+ `{id}/download/`) |
| Audit | `audit/` (+ `verify/`). Admins and auditors only. |
| Health | `health/`: status for anyone; DB/Redis checks and tool versions (TSK, libewf, YARA) for signed-in users |
| WebSocket | `/ws/cases/{id}/jobs/`: `{"type":"job","job":{…}}` on every progress update |
