# DFIR Evidence Platform

A self-hosted web platform for **disk forensics**. Register a disk image, prove its
integrity, browse its partitions and file systems, recover deleted and carved files,
extract Windows and browser artifacts, triage suspicious executables, build a
timeline, and write a report. An append-only audit trail and a hash-chained chain
of custody record every step.

![Case overview, dark theme](docs/screenshots/overview-dark.png)

### Try it online

**[dennis027.github.io/disk-forensics](https://dennis027.github.io/disk-forensics/)**: sign in with the shared demo account.

| Username | Password |
|---|---|
| `demo` | `explore-the-evidence` |

The demo account is an analyst on a **synthetic** training case (DFIR-2026-001, a simulated
data-exfiltration investigation). You can browse the evidence, file systems, artifacts,
timeline and suspicious files, search, export, add notes and findings, and generate a
report. It cannot open cases, upload evidence or manage users. Everyone shares this
account, so don't enter anything personal.

It runs on free hosting: the first request after 15 minutes of inactivity takes about a
minute while the server wakes up. If sign-in shows a network error, wait and try again.

> **Ground rules this project follows**
> * **The platform never executes evidence.** Executable analysis is static only.
> * **It never invents results.** If a parser fails or a format is unsupported, the
>   UI and the report say so.
> * **Synthetic evidence is labelled everywhere:** in a banner on every case page,
>   on every evidence item and on every report page.
> * **An automated score is not a verdict.** Only an analyst can mark a file as
>   malicious, and they must write a justification to do so.

---

## Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Quick start](#quick-start)
- [Try the demo case](#try-the-demo-case)
- [Hosted demo (Render + Neon + GitHub Pages)](#hosted-demo-render--neon--github-pages)
- [Using the platform](#using-the-platform)
- [Configuration](#configuration)
- [Architecture](#architecture)
- [Project layout](#project-layout)
- [Development](#development)
- [Tests](#tests)
- [Troubleshooting](#troubleshooting)
- [Documentation](#documentation)
- [Legal and ethical use](#legal-and-ethical-use)

---

## Features

| Area | What it does |
|---|---|
| **Evidence** | E01/Ex01 (multi-segment), RAW/DD/IMG (split `.001`…). Upload through the browser or pick from a read-only import folder. Computes MD5, SHA-1 and SHA-256 of both the container and the decoded media. Compares E01 embedded hashes and declared hashes at ingest. Re-verifies before and after analysis. Hash-chained chain of custody. |
| **Volumes** | MBR and GPT. File system, label and serial for each volume. Unpartitioned gaps. Honest *unsupported* / *partial* states (APFS). |
| **File systems** | NTFS, FAT12/16/32, exFAT, ext2/3/4 (HFS+ where The Sleuth Kit supports it). Tree browser, MACB times with NTFS `$SI` and `$FN` side by side, alternate data streams, hidden and system flags, hex view of any file or stream, audited export. |
| **Deleted files** | Recovery through file-system metadata, graded against `$Bitmap` or the FAT table as recoverable / partially overwritten / overwritten. ext4 is reported as metadata-only, because the kernel clears extents. |
| **Carving** | Structure-aware carving (JPEG, PNG, GIF, PDF, ZIP/OOXML, SQLite) over unallocated space and unpartitioned gaps. Each result records its exact image offset, validation state and confidence. Truncated files come out as `PARTIAL`. |
| **Artifacts** | Registry (SYSTEM, SOFTWARE, SAM, NTUSER: USB history, mounted devices, Run keys, UserAssist, RecentDocs, typed paths, profiles), EVTX, Prefetch v17–30 (including MAM-compressed), LNK, Recycle Bin `$I`, scheduled tasks, startup folders, Chrome/Edge/Firefox history and downloads, EXIF/PDF/Office/e-mail metadata. |
| **Suspicious files** | PE structure and imports, section entropy, strings and IOC extraction, YARA (versioned rule sets), context (location, persistence, download origin), timestomp indicators. Optional VirusTotal lookup that sends only the hash. |
| **Timeline** | Events from every source, normalised to UTC. Each keeps its original value and format. FAT local times are re-anchored to the case timezone. Caveats are listed per event. Histogram with zoom, related-event lookup, CSV/JSON export. |
| **Search** | Text (ASCII and UTF-16LE), regex and hex search across the whole raw image, including slack and unallocated space. Every hit is mapped to its volume, file and region. Hex/sector viewer with a data inspector. |
| **Correlation** | Matches LNK volume serial ↔ acquired volume, USB device ↔ registry records, download ↔ file on disk ↔ suspicious result, identical files across evidence items, and Recycle Bin entries. |
| **Case work** | Roles: Super Admin, Forensic Admin, Lead, Analyst, Auditor. Case membership (non-members get 404). Notes with revision history, bookmarks, tags. Findings of three kinds: observed fact, automated detection, analyst interpretation. Facts and detections must cite evidence, and a second person must review each finding. |
| **Reports** | PDF (WeasyPrint) or HTML: evidence and integrity tables, custody, methodology, tool versions, findings by kind with source locators, timeline excerpt, limitations. The report's own SHA-256 is recorded and audited. |
| **Audit** | Append-only (PostgreSQL triggers reject UPDATE, DELETE and TRUNCATE) and hash-chained. Chain verification runs in the UI and every hour. |
| **Interface** | Light and dark themes, collapsible sidebar, Ctrl K command palette, case switcher, live job progress over WebSockets, guided tour for the demo case. |

What it does **not** do, or does only partly, is listed in
[docs/limitations.md](docs/limitations.md).

---

## Screenshots

All screenshots show the synthetic training case **DFIR-2026-001**. Every person,
organisation and device in it is fictional.

| | |
|---|---|
| **Sign in**<br>![Sign-in page](docs/screenshots/login.png) | **Cases**<br>Status filters, search, lead investigator and evidence count per case.<br>![Cases list](docs/screenshots/cases.png) |
| **Case overview (light)**<br>Key counts, evidence integrity and analysis status, charts.<br>![Case overview, light theme](docs/screenshots/overview-light.png) | **Evidence item**<br>Acquisition details and every hash record: ingest, pre-analysis and post-analysis.<br>![Evidence detail](docs/screenshots/evidence-detail.png) |
| **File system**<br>Tree browser with deleted, anomaly, ADS and extension-mismatch filters.<br>![File system browser](docs/screenshots/filesystem.png) | **Timeline**<br>Every source normalised to UTC, with a zoomable histogram and category filters.<br>![Timeline](docs/screenshots/timeline.png) |
| **Artifacts**<br>Parsed registry, LNK, Prefetch, browser and metadata records, by type.<br>![Artifacts](docs/screenshots/artifacts.png) | **Suspicious files**<br>Heuristic scores from static analysis. The analyst verdict is a separate step.<br>![Suspicious files](docs/screenshots/suspicious.png) |
| **Correlations**<br>Exact value matches across artifacts and evidence items.<br>![Correlations](docs/screenshots/correlations.png) | **Hex / sector viewer**<br>Read-only view of the decoded media with offset, sector and region.<br>![Hex viewer](docs/screenshots/hex.png) |
| **Guided tour**<br>Walks a new examiner through the demo case, page by page.<br>![Guided tour](docs/screenshots/tour.png) | **Command palette (Ctrl K)**<br>Jump to any page of the open case, or to another case.<br>![Command palette](docs/screenshots/palette.png) |

---

## Quick start

**You need:** Docker with Compose v2, about 3 GB of free RAM, and an x86-64 machine.
You don't need Node or Python on the host.

```bash
git clone <this repository> disk-forensics && cd disk-forensics

make env    # 1. write .env with random secrets (prints nothing secret)
make up     # 2. build and start everything; the first build compiles TSK/libewf (~10 min)
```

**3. Find your login.** `make env` generates the first Super Administrator's
credentials:

```bash
grep DFIR_ADMIN_ .env
# DFIR_ADMIN_USERNAME=admin
# DFIR_ADMIN_PASSWORD=<random>
```

**4. Open https://localhost:8443.** The TLS certificate is self-signed unless you
put your own `tls.crt` and `tls.key` in `./certs/`, so your browser will show a
warning. Accept it to continue.

**5. Check it is healthy.**

```bash
make ps     # every service should be "running"; migrate and volume-init should be "exited (0)"
```

| Command | What it does |
|---|---|
| `make env` | Creates `.env` with random secrets, but only if `.env` does not exist yet |
| `make up` | Builds the images and starts the stack in the background |
| `make ps` | Shows service status |
| `make logs` | Follows the logs of every service |
| `make down` | Stops the stack. Data is kept in Docker volumes |
| `make demo` | Loads the synthetic demo case into a running stack |
| `make test` | Runs the engine and backend test suites |

---

## Try the demo case

```bash
make demo
```

This loads **Case DFIR-2026-001: Suspicious Data Exfiltration Investigation**. It
holds two synthetic E01 images: a Windows workstation (GPT, NTFS) and a USB stick
(MBR, FAT32). Both were built from scratch with real file-system tools. They go
through the normal pipeline: ingest, hashing, verification and full analysis.
Nothing in the case is pre-computed. Analysis takes a minute or two, and you can
follow it live under **Processing jobs** or with the bell in the top bar.

A **guided tour** starts the first time you open the case. It points you to where
to look: integrity, volumes, USB history, correlations, the suspicious executable,
recovery, the timeline, findings and the report. The platform's own analysis
produces what you find there.

The full walkthrough, with the expected answers, is in
[docs/demo-walkthrough.md](docs/demo-walkthrough.md).

`make demo-build` rebuilds the synthetic evidence. It needs FUSE in a privileged
builder container, but only at build time. If you want event logs in the image, put
real-format `.evtx` files in `demo/builder/inputs/evtx/` first. The builder never
fabricates them.

---

## Hosted demo (Render + Neon + GitHub Pages)

You can also run the platform on free hosting, for people to try the demo case without Docker:

| Part | Host |
|---|---|
| Frontend | GitHub Pages: `https://dennis027.github.io/disk-forensics/` |
| API, analysis, live progress | Render free web service (`render.yaml`) |
| Database | Neon Postgres |

Visitors sign in with the shared demo account (see [Try it online](#try-it-online)), set
with `DFIR_DEMO_USERNAME` / `DFIR_DEMO_PASSWORD`.

The hosted setup runs everything in **one process**: no Redis and no separate workers.
Sign-in uses **bearer tokens** instead of cookies, because the frontend and the API are
on different sites. The free plan has **no persistent disk**, so the demo case is restored
(and hash-verified) on every boot, while uploaded images are lost when the service
restarts. The forensic worker's isolation doesn't exist there, so use it only for the
synthetic demo or images you trust. Setup steps and trade-offs:
[docs/deploy-render.md](docs/deploy-render.md).

---

## Using the platform

### 1. Open a case

**Cases → New case.** Give it a number (e.g. `IR-2026-014`), a title, and the
**evidence source timezone**. The platform uses that timezone to interpret
local-time timestamps such as FAT and EXIF. Only Lead investigators and
administrators can open cases. Add colleagues under **Team**. Users who are not
members of a case cannot see that it exists.

### 2. Add evidence

**Evidence → Add evidence.** Use one of two sources:

- **From import folder:** copy large images into `./import/` on the server. It is
  mounted read-only into the platform. Pick the first segment (`.E01` / `.001`) and
  the platform finds the remaining segments automatically.
- **Upload:** send the image through the browser (up to `NGINX_MAX_UPLOAD`, 20 GB by default).

Fill in what you know from the acquisition log: make, model, serial, examiner,
tool, and the **declared hashes**. The platform checks those hashes at ingest. Leave
**Start full analysis after ingest** ticked to run the whole pipeline.

### 3. Follow the analysis

Each evidence item goes through *ingest (copy, hash, check declared and embedded
hashes) → pre-analysis verification → partitions → file systems → file hashing and
signatures → deleted-file recovery → carving → artifacts → suspicious-file analysis →
timeline → post-analysis verification*. Correlations are computed from those results. You can follow it on **Processing jobs**, in the sidebar's live-jobs
card, or with the bell in the top bar. Status chips show **integrity**
(`Verified` / `Mismatch`) and **analysis** (`Complete` / `Complete with warnings` /
`Failed`).

### 4. Examine

| Page | Use it to |
|---|---|
| **Overview** | See counts of files, deleted files, recovered items, timeline events, suspicious files and anomalies. Each card links to its page. |
| **Volumes** | Check partition layout, file-system type, label, serial, and how much space is unallocated. |
| **File system** | Browse the tree and filter for deleted, anomalies, ADS and extension mismatches. Open the hex view or export a file (the export is audited). |
| **Recovery & carving** | Look through deleted files with a recoverability grade, and carved files with offset, validation and confidence. |
| **Artifacts** | Filter registry, event log, Prefetch, LNK, browser and metadata records by type and evidence item. |
| **Timeline** | Filter by category and text, and zoom on the histogram. Export to CSV or JSON. |
| **Suspicious files** | Review scores, see why a file scored (PE, entropy, strings, YARA, context) and record a verdict with a justification. |
| **Correlations** | Read cross-evidence matches. Each one is a value match. Interpreting it is your job. |
| **Keyword search / Hex viewer** | Search the raw image, including slack and unallocated space, and inspect any sector. |

### 5. Record and report

- **Notes and bookmarks:** working notes, with revision history.
- **Findings:** choose the right kind. *Observed facts* and *automated detections*
  must cite evidence. *Interpretations* are your opinion and are labelled that way.
  Another investigator, a case Lead or an administrator, must review each finding before it
  can go into a report. Nobody can review their own finding.
- **Reports:** generate a PDF or HTML report. It includes integrity records,
  custody, methodology, tool versions, limitations and findings. The report's own
  SHA-256 is recorded and audited.

### Roles

| Role | Can |
|---|---|
| **Super Admin / Forensic Admin** | Do everything, including managing users, YARA rule sets and every case. |
| **Lead** | Open cases, manage team and evidence in the cases they lead, and review other people's findings. |
| **Analyst** | Analyse, take notes, and write findings in cases they are a member of. |
| **Auditor** | Read every case, read the audit log and verify its hash chain. Cannot change anything. |

### Interface tips

- **Ctrl K** opens the command palette: pages of the open case, global pages, and other cases.
- The **case switcher** in the top bar changes cases without going back to the list.
- The **sun/moon button** switches between light and dark themes. The choice is remembered per browser.
- The **«** button collapses the sidebar to icons only.

---

## Configuration

All settings live in `.env`. `make env` creates it from `scripts/make_env.py` with
random secrets. [`.env.example`](.env.example) documents every variable.

| Variable | Default | Purpose |
|---|---|---|
| `HTTPS_PORT` | `8443` | Port the web front end listens on |
| `DJANGO_ALLOWED_HOSTS` | `localhost,127.0.0.1,api` | Host names the API answers to |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `https://localhost:8443,…` | Must include the URL you browse to |
| `DFIR_ADMIN_USERNAME` / `DFIR_ADMIN_PASSWORD` | random | First Super Administrator. Created once, on the first start |
| `MAX_UPLOAD_BYTES` / `NGINX_MAX_UPLOAD` | 20 GB | Browser upload limit |
| `VT_API_KEY` | empty | Optional. Enables hash-only VirusTotal lookups. Start with `docker compose --profile vt up -d` |

**Serving on another host name or port:** add it to `DJANGO_ALLOWED_HOSTS` and
`DJANGO_CSRF_TRUSTED_ORIGINS`, set `HTTPS_PORT`, put a real certificate in `./certs/`,
then run `make up` again.

---

## Architecture

```
browser ──TLS──▶ web (nginx, static Angular, CSP) ──▶ api (Django/DRF + Channels, ASGI)
                                                         │  PostgreSQL · Redis
                         ┌───────────────────────────────┼──────────────────────────┐
                 worker-ingest                    worker-forensic              worker-default / enrich
                 evidence: RW                     evidence: RO, no egress      reports / VT hash lookups
                 (copy + hash only)               parses untrusted data        (no evidence volume)
```

- **Isolation.** Untrusted evidence is parsed only in `worker-forensic`. That
  worker sees the evidence store read-only and has no network egress. Only
  `worker-ingest` can write to the evidence store, and it only copies and hashes.
- **Engine.** `engine/` (`dfengine`) is a plain Python package with no Django
  dependency and its own ground-truth test suite. It wraps The Sleuth Kit (pytsk3),
  libewf, YARA and a set of format parsers.
- **Backend.** Django 5.2, DRF, Channels and Celery. Celery tasks are thin adapters
  around the engine. Job progress is streamed over WebSockets.
- **Frontend.** Angular 22 (standalone components, signals, zoneless), Tailwind 4 and
  ECharts 6. It runs under a strict Content Security Policy with no inline scripts
  and no third-party origins, so its fonts and icons are bundled with the app.

More: [architecture](docs/architecture.md) · [security model](docs/security.md) ·
[API](docs/api.md) (OpenAPI at `/api/docs/`) · [design decisions](docs/adr/).

---

## Project layout

```
.
├── backend/              Django project
│   ├── apps/accounts/    users, roles, session auth
│   ├── apps/cases/       cases, membership, notes, findings
│   ├── apps/evidence/    evidence items, hashes, chain of custody
│   ├── apps/analysis/    pipeline, Celery tasks, volumes/files/artifacts/timeline, YARA
│   ├── apps/reporting/   PDF/HTML report builder
│   └── apps/audit/       append-only, hash-chained audit log
├── engine/               dfengine: image access, volumes, file systems, carving, parsers (+ tests)
├── frontend/             Angular app and nginx config
├── demo/                 synthetic DFIR-2026-001 evidence, its builder and ground truth
├── tools/imgbuilder/     builds test fixture images with a ground-truth manifest
├── docs/                 architecture, security, API, limitations, ADRs, screenshots
├── import/               read-only import folder for large images
├── certs/                optional TLS certificate (tls.crt / tls.key)
├── docker-compose.yml    the platform
└── Makefile              common commands
```

---

## Development

The frontend can be built without installing Node on the host:

```bash
cd frontend
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/w" -w /w node:22-alpine \
  sh -c "npm ci && npx ng build --configuration production"
```

To work on it with live reload, run `npm start` (with Node 22) in `frontend/`. It
proxies `/api` and `/ws` to a running stack (see `frontend/proxy.conf.json`).

After changing code, rebuild only what changed:

```bash
docker compose up -d --build web                                         # frontend
docker compose up -d --build api worker-ingest worker-forensic worker-default beat   # backend / engine
```

When you change a Django model, generate the migration inside the backend image:

```bash
docker compose run --rm --no-deps -u "$(id -u):$(id -g)" -v "$PWD/backend:/app/backend" \
  migrate python manage.py makemigrations
```

---

## Tests

```bash
make test-engine    # engine against ground-truth disk images (partition offsets, hashes, recovered/carved offsets)
make test-backend   # API, RBAC, audit triggers, ingest → analysis → report, demo ground truth (throwaway Postgres)
```

The test fixtures are disk images made by `tools/imgbuilder` with planted content.
Its `manifest.json` records the true location and hash of every planted item. The
tests check against that manifest, not against the platform's own output.

CI (`.github/workflows/ci.yml`) builds the images, checks the demo evidence against
its recorded hashes, runs both test suites, builds the frontend and validates the
Compose files.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Browser warns the connection is not private | Expected with the self-signed certificate. Accept it, or put a real `tls.crt` / `tls.key` in `./certs/`. |
| `make up` stops with *service "migrate" didn't complete successfully* | Run `docker compose logs migrate`. A database migration failed, and the error is at the bottom of the log. |
| Page looks unstyled, or a giant icon fills the screen | Your browser cached an old build. Hard-refresh with Ctrl+Shift+R. |
| Login says *CSRF verification failed* | The URL you are using is missing from `DJANGO_CSRF_TRUSTED_ORIGINS` in `.env`. Add it, then run `make up`. |
| Port 8443 is already in use | Set `HTTPS_PORT` in `.env` and update `DJANGO_CSRF_TRUSTED_ORIGINS` to match. |
| Lost the admin password | Run `grep DFIR_ADMIN_ .env`. If you changed the password in the UI, reset it with `docker compose exec api python manage.py changepassword admin`. |
| An evidence item shows `Mismatch` | The computed hash differs from the declared or embedded hash. Don't rely on that image until you find out why. The custody log shows each verification. |
| Analysis shows `Complete with warnings` | Open the job under **Processing jobs**. Warnings name the parser or format that could not be handled. |
| Start again from scratch | `docker compose down -v` deletes **all** cases, evidence and audit records. Then run `make up`. |

---

## Documentation

| Document | Contents |
|---|---|
| [docs/demo-walkthrough.md](docs/demo-walkthrough.md) | The demo case step by step, with expected findings |
| [docs/deploy-render.md](docs/deploy-render.md) | Hosting on Render, Neon and GitHub Pages |
| [docs/architecture.md](docs/architecture.md) | Services, data flow, pipeline stages |
| [docs/security.md](docs/security.md) | Threat model, isolation, CSP, audit integrity |
| [docs/api.md](docs/api.md) | REST and WebSocket API (OpenAPI at `/api/docs/`) |
| [docs/limitations.md](docs/limitations.md) | What is unsupported or only partly supported |
| [docs/adr/](docs/adr/) | Architecture decision records |

---

## Legal and ethical use

Use this platform only on evidence you are authorised to examine. It has no
features for acquiring live systems remotely, and none for bypassing access
controls or encryption.
