# Deploying to Render, Neon and GitHub Pages

This is the hosted demo setup: free tiers only, three providers.

| Part | Where | Free-tier limits that matter |
|---|---|---|
| Frontend (Angular) | **GitHub Pages**, `https://dennis027.github.io/disk-forensics/` | Static files only, no server headers |
| API, analysis, WebSocket | **Render** web service, `https://disk-forensics.onrender.com` | 512 MB RAM, sleeps after 15 min idle, no persistent disk |
| Database | **Neon** Postgres | 0.5 GB storage, compute suspends when idle |

For real casework, use the Docker Compose stack described in the [README](../README.md).
The hosted setup exists so people can try the platform on the synthetic demo case.

## How it differs from the Compose stack

| Compose stack | Hosted on Render |
|---|---|
| Separate Celery workers, Redis and beat | One process. Tasks run one at a time on a background thread (`DFIR_INPROCESS_TASKS=true`). Periodic jobs (audit-chain check, scratch cleanup) run on a timer thread. |
| Isolated `worker-forensic` (evidence read-only, no network) parses evidence | The API process parses evidence. **The isolation boundary from [security.md](security.md) does not exist here.** Only analyse the synthetic demo case or images you trust. |
| Evidence store on a Docker volume | Evidence on the container's temporary disk. On every boot, the demo images are copied back from the Docker image and checked against the SHA-256 recorded at ingest, and the check is written to the chain of custody. **Uploaded images are lost** when the service restarts or sleeps, and so are exports, carved files and generated reports. |
| Session cookie, `SameSite=Strict`, CSRF | Bearer token (`DFIR_AUTH_MODE=token`). The frontend is on another site, and browsers such as Brave and Safari block third-party cookies. Tokens expire after 8 hours, are deleted at logout and are kept in `sessionStorage`. The WebSocket sends the token as a subprotocol, so it never appears in a URL. |
| CSP sent by nginx | CSP set with a `<meta>` tag in `src/index.ghpages.html`. Pages cannot send headers, so `frame-ancestors` is not enforced. |

Jobs that were running when the service restarted are marked *failed* at the next
boot, with a message saying why. Run them again.

## One-time setup

### 1. Neon: create the database

1. At https://console.neon.tech create a project. Choose **AWS US East 2 (Ohio)**
   so the database sits next to Render's Ohio region (`region: ohio` in `render.yaml`).
   If you pick another Neon region, change `region` in `render.yaml` to the closest Render
   region: every analysis run makes thousands of queries, so distance adds up.
2. On the project dashboard, select **Connect**, then turn **Connection pooling off** (the
   *direct* connection), and copy the connection string. It looks like:
   ```
   postgresql://neondb_owner:…@ep-xxxx.c-2.us-east-2.aws.neon.tech/neondb?sslmode=require
   ```
   The direct connection is recommended. If you use the pooled one (`-pooler` in the host
   name), the API turns off server-side cursors automatically.

Migrations create the `pg_trgm` extension and the append-only triggers. Neon's owner
role is allowed to do both.

### 2. Render: create the API service

1. At https://dashboard.render.com select **New → Blueprint** and connect the
   `dennis027/disk-forensics` repository. Render reads [`render.yaml`](../render.yaml).
2. When asked for `DATABASE_URL`, paste the Neon connection string. Paste it only
   there: never commit it to the repository.
3. Apply. The first build compiles The Sleuth Kit and libewf, which takes about 10–15 minutes.
4. Get your admin password: **disk-forensics → Environment → `DFIR_ADMIN_PASSWORD`**.
   The username is `admin`.

When it starts for the first time, the service runs migrations, creates the admin
user, and loads the demo case DFIR-2026-001. Analysing the demo case takes a few
minutes on the free CPU.

**If Render gives the service a different URL** (because the name is taken), update it in two places:
- `frontend/src/environments/environment.ghpages.ts` (`apiOrigin`)
- `frontend/src/index.ghpages.html` (the `connect-src` in the CSP, `https://` and `wss://`)

### 3. GitHub Pages: publish the frontend

1. In the repository, go to **Settings → Pages → Build and deployment → Source** and choose **GitHub Actions**.
2. Push to `main`, or run **Actions → frontend → GitHub Pages → Run workflow**.

The workflow (`.github/workflows/pages.yml`) builds with `--configuration ghpages`.
That build points at the Render API, uses token sign-in and the `/disk-forensics/`
base path, and copies `index.html` to `404.html` so deep links work.

### 4. CI: test, migrate, then deploy

The `deploy-api` job in `.github/workflows/ci.yml` releases the API. On a push to `main`,
once the engine and backend tests pass, it migrates the Neon database and then calls
Render's Deploy Hook. A failing migration stops the release before Render deploys anything.
Pushes that change only the frontend or docs skip it.

1. Render: **disk-forensics → Settings → Deploy Hook**, copy the URL. Set **Auto-Deploy** to **Off**.
2. GitHub: **Settings → Environments → New environment** `production`, then add two secrets:
   - `NEON_DATABASE_URL`: the same connection string as Render's `DATABASE_URL`
   - `RENDER_DEPLOY_HOOK_URL`: the Deploy Hook URL

The start script still runs `migrate`; after CI has migrated, it has nothing to do.

## Day to day

- **Deploys:** CI migrates Neon and deploys to Render when `backend/`, `engine/`, `demo/`
  or `deploy/` change on `main` and the tests pass. Pages redeploys when `frontend/` changes.
- **First request after idle:** Render's free service sleeps after 15 minutes. The
  next request wakes it, which takes about a minute. While it's asleep, the sign-in
  page shows a network error. Wait, then try again.
- **Logs:** the Render dashboard, under **disk-forensics → Logs**. Boot messages
  show the demo restore, for example `DFIR-2026-001-E001: restored … (SHA-256 verified)`.

## Environment variables (Render)

| Variable | Value | Purpose |
|---|---|---|
| `DATABASE_URL` | Neon connection string | Database (overrides the `POSTGRES_*` variables) |
| `DFIR_AUTH_MODE` | `token` | Bearer-token sign-in for the cross-site frontend |
| `DFIR_INPROCESS_TASKS` | `true` | Tasks on a background thread, with no Redis or separate workers |
| `CORS_ALLOWED_ORIGINS` | `https://dennis027.github.io,http://localhost:4200` | Sites allowed to call the API and open the job WebSocket |
| `DJANGO_ALLOWED_HOSTS` | `.onrender.com` | The API's own host name |
| `DJANGO_SECRET_KEY` | generated | Django signing key |
| `DFIR_ADMIN_USERNAME` / `DFIR_ADMIN_PASSWORD` | `admin` / generated | First administrator, created once |
| `DFIR_DEMO_USERNAME` / `DFIR_DEMO_PASSWORD` | `demo` / `explore-the-evidence` | Shared public demo account, shown on the sign-in page. An analyst on the demo case only: it can't open cases, upload evidence, manage users or edit its profile. The password is re-applied at every boot. Keep both equal to `demoLogin` in `frontend/src/environments/environment.ghpages.ts` |
| `MAX_UPLOAD_BYTES` | 1 GB | Upload limit. The container's disk is small and temporary |

## Running the hosted configuration locally

You can test what Render runs before you push, using the same image and a local
Postgres. Memory is capped at the free plan's 512 MB:

```bash
docker run --rm -p 10000:10000 --memory 512m \
  -e DATABASE_URL=postgresql://dfir:…@host.docker.internal:5432/dfir_render \
  -e DJANGO_SECRET_KEY=dev -e DJANGO_ALLOWED_HOSTS=localhost \
  -e DFIR_AUTH_MODE=token -e DFIR_INPROCESS_TASKS=true \
  -e CORS_ALLOWED_ORIGINS=http://localhost:4200 \
  -e DFIR_ADMIN_USERNAME=admin -e DFIR_ADMIN_PASSWORD=change-me-please \
  dfir-backend:latest /app/render-start.sh
```
