# Security model

## Threats considered

1. **Malicious evidence.** Crafted file systems, hives, SQLite databases, archives
   or PEs aimed at the parsers.
2. **Insider misuse.** A user reaching cases they are not assigned to, or changing
   history.
3. **Web attacks.** XSS through evidence-derived strings, CSRF, session theft,
   path traversal in imports and exports.
4. **Evidence tampering.** Accidental writes to evidence, or edits to audit and
   custody records after the fact.

## Controls

**Evidence is never executed.** No code path runs, loads or opens evidence
content with an interpreter. PE analysis uses `pefile`. Scripts are only scanned for
tokens. Archives are listed, never extracted, and a decompression-ratio check
applies.

**Parser isolation.** All untrusted parsing happens in `worker-forensic`, which has:

* a read-only evidence mount and a read-only root filesystem;
* no network egress (it sits on an `internal` Docker network);
* tmpfs scratch space;
* memory and CPU limits, plus Celery hard and soft time limits;
* `max-tasks-per-child`, so a parser that leaks or misbehaves cannot persist.

> **Hosted demo exception.** The single-container Render deployment
> ([deploy-render.md](deploy-render.md)) has no `worker-forensic`: evidence is parsed
> inside the API process, which has network access and a writable store. The controls
> above do not apply there. Use that deployment only for the synthetic demo case or
> images you trust. It also replaces the `SameSite=Strict` session cookie with expiring
> bearer tokens, because its frontend is on another site.

Size caps apply to artifact reads, suspicious-file reads, EVTX record counts,
search hits and hex reads (64 KiB per request).

**Write path for evidence.** Only `worker-ingest` mounts the store read-write. It
writes each file once (`open(..., "xb")`), then sets mode 0444 on files and 0555 on
the directory. Analysis starts and ends by re-hashing the media. A mismatch halts
the run and is displayed as an integrity failure.

**Authentication.** Django sessions with an HttpOnly, Secure, SameSite=Strict
cookie, plus a CSRF token in a header. Login is throttled and every attempt is
audited. There are no tokens in localStorage. Passwords go through Django's
validators.

**Authorisation.** Roles are global. Case access comes from membership. For a
non-member, a case and every object in it return **404**, so the case's existence
is not leaked. Every case-scoped queryset goes through `cases_for(user)`.

* Auditors are read-only.
* Only leads and admins can open cases or register evidence.
* A finding's author cannot review it.
* Account records (email, last login) are visible to administrators only.
* Accounts are deactivated, never deleted.

**Audit and custody integrity.** Each audit entry stores
`sha256(prev_hash + canonical_json(entry))`, and appends are serialised with a
PostgreSQL advisory lock. Triggers reject UPDATE, DELETE and TRUNCATE on the audit
and custody tables. The one exception is the placeholder→final hash write inside
the inserting transaction, and only if every other column is unchanged. A database
superuser could still disable the triggers. In that case the chain verification
(UI, API and hourly beat task) detects the edit, which a test demonstrates.

**Web.**

* Angular escapes all interpolated values, and evidence-derived strings are never
  bound as HTML.
* nginx sends a strict CSP: no inline script, `frame-ancestors 'none'`, and
  `object-src 'none'`. It also sends HSTS, nosniff, `Referrer-Policy: no-referrer`
  and COOP.
* File exports are served as `application/octet-stream` with a generated name
  (`<evidence>_vol<n>_inode<m>.<ext>.bin`), so a carved HTML/SVG file can never run
  in the platform's origin.
* Image previews are served only for validated JPEG/PNG/GIF, with a fixed content
  type and `CSP: default-src 'none'`.
* Reports are served with a restrictive CSP.

**Path handling.** Import and export paths are resolved with
`safepath.contained()`. That means no absolute paths, no `..` and no symlinks, and
evidence names must pass an allow-list pattern.

**Secrets.** Secrets come only from `.env` (`make env` generates random values).
None have defaults in production. The VirusTotal key lives only in `worker-enrich`,
and lookups send the SHA-256 only.

## Out of scope / known gaps

* TLS defaults to a self-signed certificate. Put real certificates in `./certs`.
* There is no MFA, and no SSO/LDAP yet.
* Evidence is stored unencrypted at rest. Use encrypted volumes on the host.
* The container sandbox is Docker defaults plus the hardening above. A
  gVisor/seccomp profile for `worker-forensic` would add defence in depth.
