# Architecture

## Components

| Service | Image | Network | Evidence store | Purpose |
|---|---|---|---|---|
| `web` | nginx-unprivileged + Angular build | edge | none | TLS, static UI, strict CSP, reverse proxy for `/api` and `/ws` |
| `api` | `dfir-backend` | edge + backend | **read-only** | REST API (DRF), WebSockets (Channels), hex/byte reads, exports |
| `worker-ingest` | `dfir-backend` | backend | **read-write**, the only one | Copies evidence into the store, chmods it 0444/0555, hashes |
| `worker-forensic` | `dfir-backend` | backend (internal, no egress) | **read-only** | Every parser of untrusted data: TSK, registry, EVTX, carving, YARA |
| `worker-default` | `dfir-backend` | backend | none | Report generation |
| `worker-enrich` (profile `vt`) | `dfir-backend` | backend + egress | none | VirusTotal hash lookups (hash only, never content) |
| `beat` | `dfir-backend` | backend | none | Hourly audit-chain verification, scratch clean-up |
| `postgres`, `redis` | upstream | backend | none | State, Celery broker, Channels layer |

The `backend` network is `internal: true`, so no container on it can reach the
Internet. Only `web` publishes a port. All Python containers run as UID 10001 with a
read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, tmpfs `/tmp`, an
init process and memory/CPU limits.

## Code layout

```
engine/dfengine/          forensic engine (no Django)
  image/                  E01 (pyewf) / RAW / split RAW → ImageSource; AFF4 refused with a reason
  hashing.py              streaming MD5/SHA-1/SHA-256 of containers and decoded media
  volumes.py              partition tables, FS detection, labels, serials, capability report
  fs/                     walker (deleted + orphan entries), MACB/$FN, ADS, content streaming, unallocated map
  carving/                structure-aware carvers + validators
  artifacts/              registry, evtx, prefetch, lnk, recycle, browsers, tasks, metadata
  suspicious/             PE/strings/IOCs/entropy/YARA/context scoring
  search.py               raw-image keyword/regex/hex search
  timeutil.py             FILETIME/WebKit/PRTime/Unix → UTC, plausibility window
  synthetic/              spec-following *writers* (regf hives, LNK, prefetch+MAM, $I, task XML, Chromium DB)
backend/
  config/                 settings, Celery routing, ASGI (HTTP + WS)
  apps/accounts           users, roles, session auth + CSRF, bootstrap
  apps/audit              hash-chained append-only audit log
  apps/cases              cases, membership, findings (+ references), notes, tags, bookmarks, load_demo
  apps/evidence           evidence items, segments, hash records, custody chain, ingest/verify tasks
  apps/analysis           pipeline stages, models for volumes/files/artifacts/timeline/…, search, correlation
  apps/reporting          report snapshot + WeasyPrint/HTML rendering
frontend/src/app          core (api, auth, sockets), shared (chart, hex view), layout (shell, tour), pages
tools/imgbuilder/         privileged, build-time-only image builder (ntfs-3g, mtools, e2fsprogs, ewfacquire, faketime)
demo/                     committed synthetic E01s + scenario.json (ground truth) + builder
```

## Evidence lifecycle

1. **Register** (`POST /api/evidence/`). Metadata, optional declared hashes and a
   custody `REGISTERED` event. Upload goes to `incoming/`. Import paths must
   resolve inside the read-only `import/` mount (no symlinks, no `..`, no absolute
   paths).
2. **Ingest** (`worker-ingest`). The worker copies segments into
   `evidence/<uuid>/`, hashing while it copies. Files become 0444 and the directory
   0555. Then it computes the **container** hash (stored bytes) and the **media**
   hash (decoded stream). The media hash is compared with the E01's embedded MD5
   and SHA-1 and with any declared hashes. A mismatch sets
   `integrity_status=MISMATCH`, which shows in red everywhere. A custody event
   `INGESTED` is recorded.
3. **Analyse** (`worker-forensic`). The run starts with `PRE_HASH` (re-hash; the
   run stops if it differs from ingest). Then the stages run: volumes → file
   systems → file hashes → deleted recovery → carving → artifacts → suspicious →
   timeline. It ends with `POST_HASH`. Each stage is a child job with real
   progress. A failed stage is reported and the remaining stages still run.
4. **Review** (UI). Explorer, artifacts, timeline, correlations, search and hex.
   Exports are streamed, audited and recorded as custody `EXPORTED`.
5. **Report** (`worker-default`). Snapshot, then PDF or HTML, then SHA-256, then
   an audit record.

## Traceability

Every derived record carries a *locator*: evidence item, volume index,
inode/MFT entry, image byte offset, and source path for artifacts, plus parser
name and version. References from findings, notes, bookmarks and tags use typed
`{type, id}` refs, which are resolved only within the same case
(`apps/common/refs.py`). The report prints each finding's locators, so a reader can
find the bytes behind every statement.

## Time handling

The database stores everything as UTC. Each timeline event also keeps:

* `ts_original`, the raw value (e.g. a FILETIME integer);
* `ts_source_format`, the format it came in (FILETIME, WebKit, PRTime, Unix, FAT-local, …);
* `caveats`, for example "stored as local time; interpreted in Europe/Oslo".

FAT and EXIF local times are re-anchored using the case's `source_timezone`. Values
outside 1980–2100 are dropped as implausible rather than shown. The UI converts
times to each user's display timezone and says which zone it used.
