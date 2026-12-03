# Implementation Plan — Digital Forensics & Evidence Recovery Platform

Status: **Draft for review** (before Phase 1) · Date: 2026-12-04

This document covers spec §20 ("Analyze before coding"). It covers requirement
evaluation, library capabilities and limits, architecture, data model, processing
pipeline, Docker design, risks, the phased roadmap and acceptance criteria.

---

## 1. Requirements evaluation

The spec describes roughly what Autopsy + parts of UFS Explorer + parts of Belkasoft do.
One developer cannot finish all of it to production depth. So the plan sorts every
requirement into one of three tiers. That keeps the "no placeholders, no fake results"
rule honest: if a feature is not built, the UI says so. It is never stubbed.

| Tier | Meaning | Examples |
|---|---|---|
| **Core** | Must work end-to-end against the demo image. The success definition (§19) depends on it. | E01/RAW import, hashing + verification, custody, partitions, NTFS/FAT/exFAT/ext4 browsing, deleted-entry recovery, header/footer carving, registry/USB/browser/recycle-bin/prefetch/evtx artifacts, suspicious-file analysis, YARA, timeline, hex viewer, keyword/regex search, audit chain, PDF/HTML report |
| **Supported-if-library-allows** | Implemented through a library. Capability is reported per image, and gaps are shown as "unsupported/partial". | HFS+, APFS, AFF4, ext4 deleted-file content, NTFS $UsnJrnl/$LogFile parsing, PST email |
| **Optional / stretch** | Built after Core is green. Off by default. | OpenSearch, VirusTotal, PhotoRec integration, physical-disk acquisition from a host agent, evidence comparison across cases |

Two requirements need a precise reading:

* **"Physical disk acquisition"**: giving a web container raw block devices is a
  security anti-pattern. Acquisition is a separate **host-side CLI agent**
  (`dfir-acquire`). It reads a device you name read-only, streams to E01/RAW, hashes
  in-stream and registers the result with the API. The web app only ever *imports*
  images. This is also how real labs work: acquisition hardware/software is kept
  apart from the analysis platform.
* **"Never simulate"**: the demo image is synthetic, but all processing of it is
  real. Every synthetic evidence item has `is_synthetic=true`. The UI shows a
  persistent **SYNTHETIC EVIDENCE** banner, and reports print it on every page.

---

## 2. Forensic library assessment

| Need | Library | Capability | Limits / risk | Decision |
|---|---|---|---|---|
| Volume systems | **pytsk3** (TSK 4.12.x bindings) | DOS/MBR, GPT, BSD, Sun, Mac partition tables | — | Core |
| File systems | **pytsk3** | NTFS, FAT12/16/32, exFAT, ext2/3/4, HFS+, ISO9660, UFS | APFS exists in TSK 4.12 but is incomplete/unreliable through pytsk3; no encrypted APFS; no ReFS, Btrfs, XFS | NTFS/FAT/exFAT/ext* Core; HFS+ supported-if; APFS reported as "experimental" with a capability probe |
| Deleted files | pytsk3 (`TSK_FS_META_FLAG_UNALLOC`) | Good on NTFS (MFT records remain) and FAT (first char replaced, cluster chain lost → contiguous assumption) | **ext4 zeroes extent tree on delete** → names/inodes recoverable, content usually not. Must be shown as "metadata only" | Core, with per-FS confidence rules |
| EWF/E01 | **libewf / pyewf** (`libewf-python`) | Read E01/Ex01/S01, multi-segment, stored MD5/SHA1 | pip package builds from source (needs toolchain); version drift | Core; build in a Docker builder stage, pin version |
| E01 creation | `ewfacquire` (ewf-tools) | Used by the acquire agent and the demo builder | — | Core |
| AFF4 | `pyaff4` | Read AFF4 standard images | Poorly maintained; Py3 compatibility patchy | Supported-if; spike in Phase 4, drop with documented reason if broken |
| Registry | **regipy** | Hive parsing + plugins (USBSTOR, MountedDevices, UserAssist, ShimCache, Amcache, Run keys, profile list) | Transaction-log replay is limited → report dirty hives | Core |
| Event logs | **python-evtx** | Pure-Python EVTX → XML | Slow (~MB/s) → run as a Celery task, filter by channel/event ID | Core |
| Prefetch | custom parser + **dissect.util** (LZXPRESS-Huffman) | Win8–11 MAM-compressed prefetch on Linux | Must write versions 17/23/26/30 parsing | Core |
| LNK / Jump lists | **LnkParse3**, `olefile` | Recent files, target paths, volume serials (USB correlation) | — | Core (LNK), stretch (jump lists) |
| Recycle Bin | custom `$I` parser | Trivial, well-documented format (v1/v2) | — | Core |
| Browsers | `sqlite3` (on copied DB + WAL) | Chrome/Edge `History` (WebKit epoch), Firefox `places.sqlite` (PRTime) | Must copy DB + `-wal` to scratch first; never open in place | Core |
| Metadata | `exifread`, `pypdf`, `olefile`, `zipfile` (OOXML docProps) | EXIF, PDF info/XMP, Office core props | — | Core |
| Email | stdlib `mailbox`/`email` (mbox/EML); `pypff` (PST) | — | pypff build complexity | EML/mbox Core; PST stretch |
| PE analysis | **pefile** | Headers, imports, sections, entropy, compile time, signatures present | Never executes anything | Core |
| YARA | **yara-python** | Rule compilation and scanning | Rule compilation must be validated server-side | Core |
| Carving | **custom carver** (+ optional PhotoRec) | Header/footer + structure-aware length for JPEG, PNG, GIF, PDF, ZIP/OOXML, SQLite, EVTX chunks | PhotoRec does not report per-file source offsets cleanly in batch mode | Custom carver Core (deterministic, testable, records offsets); PhotoRec stretch |
| File type | `python-magic` (libmagic) + own signature table | Extension vs. signature mismatch | — | Core |
| PDF reports | **WeasyPrint** | HTML → PDF with CSS paged media | Large dependency (Pango) | Core |

Things the Phase 1 spike must confirm before committing (each takes about an hour):
1. pytsk3 builds against the pinned base image. Smoke test on NTFS + ext4 + exFAT images.
2. pyewf reads multi-segment E01 and exposes stored hashes.
3. pyaff4 status (go/no-go).
4. pytsk3 APFS probe on a sample image (go/no-go for "experimental").

---

## 3. System architecture

```
                 ┌───────────────────────────── Docker network: edge ──────────────────────────┐
  Browser ──TLS──► nginx ──/──────────► web (Angular static build)                              │
                 │   │   ──/api, /ws──► api (Django + DRF + Channels, ASGI/uvicorn)             │
                 └───┼─────────────────────────────────────────────────────────────────────────┘
                     │            ┌──────────── Docker network: backend (internal) ────────────┐
                     │            │ api ── postgres                                             │
                     │            │  │ ── redis (Celery broker + Channels layer)               │
                     │            │ beat (Celery beat: audit-chain verification, cleanups)      │
                     │            │ worker-default  (light tasks: reports, audit, timeline)     │
                     │            │ worker-forensic (TSK, carving, parsers, YARA) — NO egress   │
                     │            └─────────────────────────────────────────────────────────────┘
                     │            ┌──────────── Docker network: enrich (egress allowed) ────────┐
                     │            │ worker-enrich (VirusTotal hash lookups ONLY; no evidence     │
                     │            │ volume mounted; receives hashes, never bytes)  [optional]   │
                     │            └─────────────────────────────────────────────────────────────┘
  Volumes:
    evidence_store  → worker-forensic:ro   api:ro (hex/byte-range reads)   ingest: rw (only the import task, see §5)
    derived_store   → worker-forensic:rw   api:ro   (exports, carved files, parsed copies, reports)
    scratch (tmpfs) → worker-forensic      (SQLite copies, decompression; wiped per task)
```

**Separation of concerns**

* `api` handles validation, authorization, case logic, queries and byte-range reads
  through a read-only image handle. It never runs a parser over a whole image.
* `worker-forensic` does all parsing of untrusted data. It has no network egress
  (`internal: true` network), runs as a non-root UID, has a read-only root FS, all
  capabilities dropped, `no-new-privileges`, CPU/memory limits, per-task
  `RLIMIT_AS`/`RLIMIT_CPU`, Celery soft/hard time limits and `max_tasks_per_child`.
  A parser crash or memory blow-up kills one task, not the service.
* The forensic engine (`engine/`) is a **plain Python package with no Django
  imports**. Celery tasks are thin adapters: they call the engine and persist the
  results. So the engine can be unit-tested against image fixtures with no
  database, and it could also ship as a CLI.

**Realtime progress**: tasks report actual units processed (bytes hashed, MFT
records walked, sectors carved) to `ProcessingJob` and publish through the Channels
Redis layer. The UI subscribes on `/ws/cases/<id>/jobs/`. No synthetic progress bars:
if a step has no measurable unit, the UI shows an indeterminate state.

**Auth**: Django session auth with HttpOnly + Secure + SameSite=Strict cookies and
CSRF. The frontend is same-origin behind nginx, so JWT-in-localStorage gives no
benefit and is worse against XSS. WebSockets authenticate with the same session.
Optional TOTP for admin roles.

---

## 4. Data model (PostgreSQL)

Conventions: UUID primary keys. Every row that came out of evidence carries a
**SourceLocator**, so any finding can be navigated back to the bytes:

```
SourceLocator = { evidence_id, partition_id?, fs_meta_addr?, stream?, path?,
                  image_offset?, length?, parser, parser_version }
```

Stored as indexed FK columns plus a JSONB copy for reports.

### accounts / cases
| Model | Key fields |
|---|---|
| `User` | username, full_name, global_role (SUPER_ADMIN, FORENSIC_ADMIN, LEAD, ANALYST, AUDITOR), is_active, mfa |
| `Case` | case_number (unique, e.g. `DFIR-2026-001`), title, description, status (OPEN, IN_PROGRESS, REVIEW, CLOSED, ARCHIVED), classification, opened_at, closed_at, lead (FK User), is_demo |
| `CaseMembership` | case, user, case_role (LEAD, ANALYST, AUDITOR_RO), added_by, added_at |

Permission model: global role gates platform actions (user admin, YARA library,
tool config). `CaseMembership` gates object access. All case-scoped querysets go
through one `CaseScopedQuerySet.for_user()` to prevent IDOR. Auditors are read-only
everywhere, plus they can read the audit log.

### evidence
| Model | Key fields |
|---|---|
| `EvidenceItem` | case, evidence_number (`DFIR-2026-001-E001`), label, kind (DISK_IMAGE, REMOVABLE_IMAGE, LOGICAL_FILE), format (E01, RAW, DD, IMG, AFF4), store_path (relative, content-addressed), size_bytes, segment_count, description, source_device (make/model/serial), acquired_by, acquired_at, acquisition_tool, acquisition_tool_version, acquisition_notes, **is_synthetic**, integrity_status (UNVERIFIED, VERIFIED, MISMATCH, ERROR), registered_by, registered_at |
| `EvidenceSegment` | evidence, index, store_path, size, sha256 (per-segment for E01 sets) |
| `HashRecord` | evidence, phase (ACQUISITION, INGEST, PRE_ANALYSIS, POST_ANALYSIS, MANUAL), scope (CONTAINER, MEDIA), md5, sha1, sha256, computed_at, computed_by/job, matches_reference (bool, null) |
| `CustodyEvent` | evidence, action (ACQUIRED, REGISTERED, TRANSFERRED, CHECKED_OUT, RETURNED, VERIFIED, SEALED, RELEASED), from_party, to_party, location, reason, occurred_at, recorded_by, prev_hash, entry_hash (chained per evidence) |

"Container" hash = hash of the E01 files. "Media" hash = hash of the decoded disk
stream, which must match the hash stored at acquisition. Both are shown in the UI, and
the difference is explained.

### analysis
| Model | Key fields |
|---|---|
| `ProcessingJob` | case, evidence, job_type, celery_task_id, status (QUEUED, RUNNING, SUCCEEDED, PARTIAL, FAILED, CANCELLED), progress_done, progress_total, progress_unit, params (JSONB), tool_versions (JSONB), error, warnings (JSONB), started/finished |
| `Volume` | evidence, vs_type, index, start_sector, length_sectors, sector_size, description, flags (ALLOC/UNALLOC/META), fs_type (null if none), fs_label, fs_serial, block_size, analysis_status (OK, PARTIAL, UNSUPPORTED, ERROR), status_reason |
| `FsEntry` | volume, meta_addr, meta_seq, parent (self-FK), name, path (text, trigram index), entry_type (FILE, DIR, LINK, …), size, allocated, deleted, orphan, hidden/system flags, si_created/modified/changed/accessed, fn_created/…(NTFS $FILE_NAME), mode/uid/gid (ext), streams (JSONB, ADS), sha256/md5 (lazily computed), mime, signature_label, ext_mismatch (bool) |
| `RecoveredItem` | case, evidence, volume, method (FS_DELETED, CARVED, UNALLOC_SLACK), fs_entry (FK null), image_offset, length, file_type, signature_hdr/ftr, validation (VALID, PARTIAL, CORRUPT, UNKNOWN), confidence (HIGH/MEDIUM/LOW + reasons JSONB), sha256, derived_path |
| `Artifact` | case, evidence, source (SourceLocator FKs), artifact_type (REG_USBSTOR, BROWSER_HISTORY, PREFETCH, EVTX_EVENT, RECYCLE_BIN, LNK, …), parser, parser_version, parse_status (OK, PARTIAL, FAILED), parse_messages, primary_ts, user_context (SID/username), data (JSONB, GIN index) |
| `TimelineEvent` | case, evidence, ts_utc, ts_original (raw text/int), ts_original_tz, ts_precision, ts_kind (MACB letter / "Last Write" / "Event Time"), category (FILE, USB, EXECUTION, WEB, DOWNLOAD, LOGON, SYSTEM, DELETION), description, source_artifact / source_fs_entry FKs, confidence |
| `SuspiciousResult` | case, fs_entry/recovered_item, checks (JSONB: one record per heuristic with evidence + explanation), yara_matches (JSONB), iocs (JSONB), score, verdict (NOT_ASSESSED, BENIGN, SUSPICIOUS, LIKELY_MALICIOUS, ANALYST_CONFIRMED_MALICIOUS), verdict_by |
| `YaraRuleSet` | name, version, source text, sha256, compiled_ok, enabled, created_by |

### investigation & reporting
| Model | Key fields |
|---|---|
| `Finding` | case, title, nature (**OBSERVED_FACT, AUTOMATED_DETECTION, ANALYST_INTERPRETATION**), severity, narrative, status (DRAFT, REVIEWED), author, reviewer |
| `FindingReference` | finding, generic FK (FsEntry, Artifact, TimelineEvent, RecoveredItem, SuspiciousResult), note. A finding without references can only be ANALYST_INTERPRETATION |
| `Tag`, `TaggedItem` | generic tagging |
| `Bookmark` | user, case, generic FK, label |
| `Note` | case, author, body (markdown), linked object (optional generic FK), created/edited, revision history |
| `Report` | case, format (PDF, HTML), template_version, generated_by, generated_at, content_sha256, derived_path, snapshot (JSONB of included IDs) |
| `AuditEntry` | seq (bigserial), ts, actor, action, object_type/id, case, ip, details (JSONB), prev_hash, entry_hash |

**Tamper evidence**: `entry_hash = SHA256(prev_hash ‖ canonical_json(entry))`. A
Postgres trigger blocks `UPDATE`/`DELETE` on `audit_entry` and `custody_event`, and
the app DB role has no `TRUNCATE`. A Celery beat job re-verifies the chain every hour
and alerts on breakage. Reports include the chain head hash at generation time.
This is tamper-*evident*, not tamper-proof: a DB superuser could rewrite the chain.
The security doc will say that, and will cover optional external anchoring
(publish the head hash periodically).

Scale: a real Windows system image has about 300k–1M `FsEntry` rows. Use bulk `COPY`
ingestion, a `(volume, parent)` index for tree navigation, `pg_trgm` for path
search, and keyset pagination in the API. Postgres handles this without OpenSearch,
so OpenSearch stays optional (it also costs about 1.5 GB RAM).

---

## 5. Forensic processing pipeline

```
 import ─► ingest_hash ─► open_image ─► volume_analysis ─► per-volume (parallel):
   │          (container+media          (mmls-equiv)         ├─ fs_enumerate (FsEntry bulk COPY, MACB, ADS, deleted)
   │           MD5/SHA1/SHA256,                              ├─ unalloc_carve           [optional, heavy]
   │           compare to stored)                            └─ ...
   │                                         ▼ (chord: all fs_enumerate done)
   │                                   signature_and_hash (mime, ext-mismatch, hash on demand / for target sets)
   │                                   artifact_discovery (locate known paths per OS profile)
   │                                   ├─ registry  ├─ evtx  ├─ prefetch  ├─ browsers  ├─ recycle  ├─ lnk  ├─ metadata
   │                                   suspicious_analysis (PE, strings, IOC, YARA, location/persistence heuristics)
   │                                   timeline_build (normalize, dedupe, categorize)
   └────────────────────────────────── post_analysis_hash (media hash re-verified; result in report)
```

Rules every step follows:
1. **Evidence is opened read-only only**: `open(path, 'rb')` via pyewf/pytsk3.
   The evidence volume is mounted `:ro` for every service except the single import
   task. That task writes to `evidence_store/incoming/`, hashes, `chmod 0444`, then
   moves to a content-addressed path. Evidence files are never re-opened writable.
2. **Derived data is kept separate**: extracted copies (SQLite DBs, hives) go to
   `scratch` (tmpfs) or `derived_store`, together with their source locator and their own hash.
3. **Steps are idempotent**: re-running a step for (evidence, step, params) replaces
   that step's derived rows in one transaction. Results are reproducible because tool
   versions and params are recorded on `ProcessingJob`.
4. **Partial results are reported honestly**: a step that hits a corrupt structure
   records `PARTIAL` with reasons and keeps the good data. It does not fail silently.
5. **Path safety**: paths from inside the image are never joined onto host paths.
   Exports use generated names (`<sha256>.<ext>`), and the original path is only metadata.
   This prevents path traversal from crafted filenames (`..\..\`, NUL, overlong names).
6. **Time normalization**: store the raw value + source epoch/tz + UTC. Display tz is
   a user setting. FAT local times need a case-level "source timezone" parameter, and
   they are flagged as such.

---

## 6. Demo evidence: Case DFIR-2026-001

This is the hardest non-obvious piece. Generating authentic-format Windows artifacts
on Linux without fakes:

| Artifact | Generation approach |
|---|---|
| Disk layout | GPT image, P1 = small EFI FAT32, P2 = NTFS "C:" (~200 MB, sparse) |
| NTFS population + deletions | `ntfs-3g` in a **builder container** (needs `/dev/fuse` + SYS_ADMIN; build time only, never at runtime) |
| USB stick | Second evidence item: FAT32 image built with **mtools** (no privileges), with copied files + deleted files |
| Registry hives (SYSTEM, SOFTWARE, NTUSER.DAT) | Start from a minimal valid hive, write keys with **hivex** (`hivexregedit --merge`): USBSTOR, MountedDevices, UserAssist, RecentDocs, Run keys, ProfileList |
| Browser history | Real SQLite schema for Chrome `History` / Edge, populated with scripted rows |
| Prefetch / LNK / $I | Written with our own format writers. The parsers are tested against them **and** against public reference samples |
| EVTX | ⚠ No maintained Python EVTX writer. See decision D1 |
| Suspicious executable | Benign, harmless PE built from C with mingw (prints a message), stamped with suspicious traits (packed-like section names, embedded URL/IP strings, odd compile time). It is labeled inert in the docs |
| Final packaging | `ewfacquire` → E01 (compresses mostly-empty disk to a few MB), expected hashes committed in `demo/manifest.json` |

The builder is deterministic: a fixed seed and fixed timestamps, set via the
`libfaketime` / `touch -d` / NTFS-3G time attributes. The E01 + manifest are committed,
so reviewers need no privileges. CI rebuilds and checks the media hash.

The scenario script (`demo/scenario.yaml`) is the single source of truth for both
the builder and the guided tour. The tour cites the *expected* evidence location for
each step. The app finds it through real processing, and the tour checks that the
found item matches, so a broken parser shows up as a red step instead of a canned answer.

---

## 7. Docker architecture

| Service | Image base | User | Notes |
|---|---|---|---|
| `nginx` | nginx-unprivileged | 101 | TLS (self-signed for dev), CSP, HSTS, upload size limit, `/api` + `/ws` proxy |
| `web` | multi-stage: node build → static served by nginx | — | Angular production build |
| `api` | python:3.12-slim-(pinned Debian) + TSK/libewf from builder stage | 10001 | uvicorn ASGI; evidence `:ro`, derived `:ro` |
| `worker-default` | same image as api | 10001 | queue `default` |
| `worker-forensic` | same image + yara, libmagic, mingw-free | 10002 | queue `forensic`; network internal; mem/cpu limits; `read_only: true`, tmpfs scratch |
| `worker-enrich` | api image | 10003 | queue `enrich`; profile `vt`; no evidence volume |
| `beat` | api image | 10001 | single instance |
| `postgres` | postgres:17 | postgres | init script creates restricted app role + audit triggers |
| `redis` | redis:7 | redis | `requirepass`, no persistence for channels; separate DB index for Celery |
| `opensearch` | — | — | profile `search`, optional |
| `demo-builder` | debian + ntfs-3g + mtools + hivex + ewf-tools + mingw | root (build-only) | profile `build-demo`; never part of `up` |

Compose profiles: default (`up` = full app), `vt`, `search`, `build-demo`.
All config comes from `.env` (an `.env.example` is committed). The secrets are
`DJANGO_SECRET_KEY`, DB/Redis passwords and `VT_API_KEY`.

---

## 8. Repository structure

```
disk-forensics/
├── README.md
├── docker-compose.yml          docker-compose.override.yml (dev)   .env.example
├── Makefile                    (up, test, lint, demo, build-demo, migrate)
├── docs/
│   ├── 00-implementation-plan.md   architecture.md   security.md   api.md (→ OpenAPI)
│   ├── forensic-methodology.md     limitations.md    demo-walkthrough.md   adr/NNNN-*.md
├── backend/
│   ├── pyproject.toml  Dockerfile
│   ├── config/                 (settings split: base/dev/prod/test, asgi, celery)
│   ├── apps/
│   │   ├── accounts/           users, roles, auth endpoints
│   │   ├── cases/              cases, membership, notes, tags, bookmarks, findings
│   │   ├── evidence/           evidence items, segments, hashes, custody, import
│   │   ├── analysis/           volumes, fs entries, jobs, recovery, artifacts, timeline, suspicious
│   │   ├── search/             keyword/regex/hash search, hex/byte-range API
│   │   ├── reporting/          report builder, templates, WeasyPrint
│   │   ├── audit/              hash-chained audit log, middleware, verification task
│   │   └── realtime/           Channels consumers
│   └── tests/                  (pytest-django; integration tests run against fixture images)
├── engine/                     ← pure-Python forensic engine, no Django
│   ├── pyproject.toml
│   ├── dfengine/
│   │   ├── image/              ewf.py raw.py aff4.py  (unified ImageSource, read-only)
│   │   ├── volumes.py  fs/ (walker, ntfs extras: ADS/$FN/$MFT, timestamps)
│   │   ├── hashing.py  signatures.py  carving/ (carvers per type, validators)
│   │   ├── artifacts/  (registry/ evtx/ prefetch/ browsers/ recycle/ lnk/ metadata/ email/)
│   │   ├── suspicious/ (pe.py strings.py ioc.py yara_scan.py heuristics.py)
│   │   ├── timeline/   (normalize.py, categorize.py)
│   │   └── safety.py   (rlimits, safe names, size caps)
│   └── tests/                  (fixture images built by scripts/tests/make_fixtures.sh)
├── acquire/                    host-side acquisition CLI (dfir-acquire) — stretch
├── frontend/                   Angular workspace (standalone components, signals)
│   └── src/app/{core,shared,features/{dashboard,cases,evidence,volumes,filesystem,
│        recovery,artifacts,timeline,hex,suspicious,search,reports,audit,admin,demo-tour}}
├── demo/
│   ├── scenario.yaml  manifest.json  builder/  evidence/DFIR-2026-001-E001.E01 …
└── .github/workflows/ci.yml    (lint, unit, integration in compose, demo hash check, image scan)
```

---

## 9. Frontend design notes

* Angular (current stable, pinned at Phase 1), standalone components, signals, and
  Tailwind with a design-token layer (a dark, dense investigative palette rather than
  admin-template cards).
* Workspace layout inspired by the reference tools, but with original styling:
  **left** an evidence tree (Case → Evidence → Volume → FS tree), **center** a
  virtualized data grid (CDK virtual scroll, server-side sort/filter), **bottom**
  inspector tabs (Hex · Text · Metadata · Source · Notes · Tags). Every row has a
  "go to source" action that resolves its SourceLocator.
* ECharts for the timeline (histogram + zoomable event lane), the file-type breakdown
  and the case dashboard.
* A guided demo tour overlay driven by `scenario.yaml`.

---

## 10. Risks & compatibility

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| R1 | pytsk3/pyewf build breakage on new Python/Debian | Blocks Phase 4 | Pin Python 3.12 + base digest; build wheels in a builder stage; spike in Phase 1 |
| R2 | No EVTX writer for synthetic logs | Demo gap | Decision D1 |
| R3 | ext4 deleted content unrecoverable | Expectation gap | Report "metadata only", carve unalloc instead, document |
| R4 | python-evtx slow on large logs | Long jobs | Channel/EventID filtering, per-file tasks, progress by records |
| R5 | Malicious parser inputs (zip bombs, recursive structures, huge SQLite) | Worker DoS | rlimits, size caps, decompression ratio caps, task time limits, isolated worker |
| R6 | Host RAM (≈15 GB total, little free) | Dev friction | Default stack target < 2.5 GB; OpenSearch off by default; worker concurrency 2 |
| R7 | Scope creep | Never finishing | Tiering in §1; each phase ends green before the next |
| R8 | APFS/AFF4 via unmaintained bindings | Feature gap | Probe + honest "unsupported" capability report |
| R9 | WeasyPrint system deps | Image size | Install only in api/worker image; reports run in `worker-default` |

---

## 11. Phased roadmap & acceptance criteria

Every phase ends with: tests green in CI, docs updated, `docker compose up` healthy,
and a Git commit/tag `phase-N`.

**Phase 1: Architecture, repo, Docker infrastructure**
- Repo skeleton per §8, compose with all core services, healthchecks, non-root, networks, volumes, `.env.example`, Makefile, CI.
- Library spike (§2 checklist), with results recorded as ADRs.
- AC: `make up` brings all services healthy; `/api/health` reports DB/Redis/Celery and the **detected versions of TSK, libewf, yara**; `docker inspect` shows non-root + read-only evidence mounts on api/workers; CI runs.

**Phase 2: Auth, permissions, case management**
- AC: five roles seeded; session login/logout/CSRF; case CRUD + membership; a non-member gets 404 on every case-scoped endpoint (tested via a parametrized test over all routes); every mutating endpoint writes an AuditEntry; chain verification passes, and a test that tampers a row via raw SQL detects the break.

**Phase 3: Evidence registration, import, hashing, custody**
- AC: upload/registered-path import of RAW/DD/IMG/E01 (multi-segment); MD5/SHA1/SHA256 computed in a Celery task with real byte progress over WS; E01 stored hash compared to computed media hash; custody events chained; evidence file is 0444 and lives on a volume mounted `:ro` in workers; a test asserts the evidence hash is identical before and after a full analysis run.

**Phase 4: Image ingestion & partition analysis**
- AC: MBR + GPT test fixtures parsed (offsets/lengths match `mmls` output in tests); FS type detected per volume; unsupported FS → `UNSUPPORTED` with reason; AFF4/APFS go/no-go documented.

**Phase 5: File-system exploration**
- AC: NTFS, FAT32, exFAT, ext4 fixtures fully enumerated; tree navigation is paginated; MACB ($SI + $FN for NTFS), ADS listed and readable; hidden/system flags; file content download goes through a streamed, size-limited, generated-name export; entry counts match `fls -r` on fixtures.

**Phase 6: Deleted-file recovery & carving**
- AC: known deleted files in fixtures are recovered with matching SHA256 (NTFS, FAT); ext4 shows metadata-only; carver finds planted JPEG/PNG/PDF/ZIP in unallocated space at **exact known offsets**; truncated planted file → `PARTIAL` + LOW confidence; ext/signature mismatch flagged.

**Phase 7: OS & browser artifacts**
- AC: each parser has unit tests against built samples **and** a public reference sample where licensing allows; USB devices (USBSTOR serial, first/last connect) correlate with the USB evidence volume serial; Chrome/Edge/Firefox history + downloads with correct epoch conversion; recycle bin original paths + deletion times; prefetch run counts/last-run times; EVTX logon/USB/service events; every artifact carries a SourceLocator and parse_status.

**Phase 8: Suspicious-file analysis**
- AC: PE metadata, strings, URL/IP/domain/hash IOC extraction, YARA (rule CRUD with compile validation), location and persistence heuristics; every flag has a human-readable explanation; nothing is labeled malicious without analyst confirmation; VT lookup (optional) sends hashes only, from `worker-enrich`; test asserts the forensic worker has no egress.

**Phase 9: Timeline & correlation**
- AC: events from FS, registry, EVTX, prefetch, browser, recycle bin, USB merged; original + UTC timestamps shown; filtering by range/category/source/text; ECharts histogram + list; annotations; CSV/JSON export; "related events" (same file path / same device serial / ±N minutes) works.

**Phase 10: Hex viewer & advanced search**
- AC: sector/offset navigation over the whole image and per-file; byte-range API capped (e.g. 64 KiB/request); hex + ASCII + data inspector (ints, FILETIME, DOS time, Unix time); binary pattern search and keyword/regex search across extracted text run as background jobs with hit locations that link to the hex view; hash lookup and duplicate detection.

**Phase 11: Reporting & audit**
- AC: PDF + HTML reports with every section in spec §11; findings grouped by nature (fact / automated / interpretation); every finding lists its source locators; tool versions and limitations included; report SHA256 recorded and itself audited; audit log UI with filter + chain status.

**Phase 12: Demo environment, testing, deployment**
- AC: fresh clone → `make demo` → the DFIR-2026-001 case is auto-created from the committed E01, processed for real, and the guided tour completes all 12 steps from spec §12 with each step's expectation verified against actual results; synthetic banner present; README with screenshots; demo video; full CI green.

Rough effort for one developer working steadily: Phases 1–3 ≈ 2 weeks, 4–6 ≈ 3 weeks,
7–9 ≈ 4 weeks, 10–12 ≈ 3 weeks.

---

## 12. Decisions needed before / during Phase 1

| ID | Decision | Options | Recommendation |
|---|---|---|---|
| D1 | Synthetic EVTX source | (a) Write a minimal EVTX writer (chunk headers, CRCs, BinXml templates) ≈ 2–3 days; (b) run a scripted scenario once in a disposable Windows VM, export logs + hives, scrub, inject into the image; (c) public sample logs (licensing varies) | **(b)** for authenticity, with the PowerShell scenario script committed for reproducibility. (a) is a strong portfolio piece if time allows |
| D2 | Auth mechanism | Session+CSRF vs JWT | Session+CSRF (see §3) |
| D3 | Demo image in Git | Commit compressed E01 (< 20 MB expected) vs. release asset | Commit it; no LFS needed at that size |
| D4 | Hosting | Local-only vs. public demo deployment | Local Compose first; a public deployment would need upload disabled + demo-only mode |
