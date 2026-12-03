"""Browser history: Chromium (Chrome/Edge) History and Firefox places.sqlite.

The database is always a scratch copy (with its -wal/-journal if present)
made by the caller; the evidence copy is never opened by SQLite.
"""

from __future__ import annotations

import sqlite3

from ..timeutil import iso, prtime, webkit
from . import ArtifactRecord, ParseOutcome, TimelineHint

PARSER_VERSION = "1.0"
MAX_ROWS = 200_000

CHROME_TRANSITIONS = {0: "link", 1: "typed", 2: "auto_bookmark", 3: "auto_subframe", 4: "manual_subframe",
                      5: "generated", 6: "auto_toplevel", 7: "form_submit", 8: "reload", 9: "keyword",
                      10: "keyword_generated"}
CHROME_DL_STATE = {0: "in progress", 1: "complete", 2: "cancelled", 3: "interrupted", 4: "interrupted"}
CHROME_DANGER = {0: "not dangerous", 1: "dangerous file", 2: "dangerous URL", 3: "dangerous content",
                 4: "maybe dangerous", 5: "uncommon content", 6: "user validated", 7: "dangerous host",
                 8: "potentially unwanted"}


def _connect(path):
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def _tables(con) -> set[str]:
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def parse_chromium(path, ctx=None) -> ParseOutcome:
    ctx = ctx or {}
    browser = "Edge" if "/microsoft/edge/" in ctx.get("path", "").lower() else "Chrome"
    out = ParseOutcome(f"{browser.lower()}_history", PARSER_VERSION)
    user = ctx.get("user")
    try:
        con = _connect(path)
        tables = _tables(con)
    except sqlite3.DatabaseError as exc:
        out.fail(f"not a readable SQLite database: {exc}")
        return out
    if "urls" not in tables:
        out.fail("no 'urls' table — not a Chromium History database")
        return out
    q = """SELECT v.id, v.visit_time, v.transition, v.visit_duration, u.url, u.title, u.visit_count, u.typed_count
           FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time LIMIT ?"""
    for r in con.execute(q, (MAX_ROWS,)):
        ts = webkit(r["visit_time"])
        trans = CHROME_TRANSITIONS.get(r["transition"] & 0xFF, str(r["transition"] & 0xFF))
        out.records.append(ArtifactRecord(
            "WEB_VISIT", f"{browser} visit: {r['title'] or ''} <{r['url']}>",
            {"browser": browser, "url": r["url"], "title": r["title"], "transition": trans,
             "visit_count": r["visit_count"], "typed_count": r["typed_count"], "visit_time": iso(ts),
             "visit_duration_us": r["visit_duration"]},
            primary_ts=ts, user=user,
            timeline=[TimelineHint(ts, "Visit", "WEB", f"{browser}: visited {r['url']}" + (" (typed)" if trans == "typed" else ""),
                                   str(r["visit_time"]), "WEBKIT")] if ts else [],
            locator_extra={"table": "visits", "row_id": r["id"]},
        ))
    if "downloads" in tables:
        cols = {c[1] for c in con.execute("PRAGMA table_info(downloads)")}
        chain = {}
        if "downloads_url_chains" in tables:
            for r in con.execute("SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index"):
                chain.setdefault(r["id"], []).append(r["url"])
        for r in con.execute("SELECT * FROM downloads LIMIT ?", (MAX_ROWS,)):
            start, end = webkit(r["start_time"]), webkit(r["end_time"]) if "end_time" in cols else None
            urls = chain.get(r["id"], [])
            target = r["target_path"] if "target_path" in cols else r["current_path"]
            danger = CHROME_DANGER.get(r["danger_type"], str(r["danger_type"])) if "danger_type" in cols else None
            rec = {
                "browser": browser, "target_path": target, "url": urls[-1] if urls else (r["tab_url"] if "tab_url" in cols else None),
                "url_chain": urls, "referrer": r["referrer"] if "referrer" in cols else None,
                "start_time": iso(start), "end_time": iso(end), "received_bytes": r["received_bytes"],
                "total_bytes": r["total_bytes"], "state": CHROME_DL_STATE.get(r["state"], str(r["state"])),
                "danger_type": danger, "opened": bool(r["opened"]) if "opened" in cols else None,
                "mime_type": r["mime_type"] if "mime_type" in cols else None,
            }
            hints = []
            if start:
                hints.append(TimelineHint(start, "Download Start", "DOWNLOAD", f"{browser}: download of {target} from {rec['url']}",
                                          str(r["start_time"]), "WEBKIT"))
            if end:
                hints.append(TimelineHint(end, "Download End", "DOWNLOAD", f"{browser}: download finished {target} ({rec['state']})",
                                          str(r["end_time"]), "WEBKIT"))
            out.records.append(ArtifactRecord("WEB_DOWNLOAD", f"{browser} download: {target} ← {rec['url']}", rec,
                                              primary_ts=start, user=user, timeline=hints,
                                              locator_extra={"table": "downloads", "row_id": r["id"]}))
    if "keyword_search_terms" in tables:
        for r in con.execute("SELECT k.term, u.url, u.last_visit_time FROM keyword_search_terms k JOIN urls u ON u.id=k.url_id"):
            ts = webkit(r["last_visit_time"])
            out.records.append(ArtifactRecord("WEB_SEARCH", f"{browser} search: “{r['term']}”",
                                              {"browser": browser, "term": r["term"], "url": r["url"], "time": iso(ts)},
                                              primary_ts=ts, user=user,
                                              timeline=[TimelineHint(ts, "Search", "WEB", f"{browser}: searched for “{r['term']}”")] if ts else []))
    con.close()
    if not out.records:
        out.status = "EMPTY"
    return out


def parse_firefox(path, ctx=None) -> ParseOutcome:
    ctx = ctx or {}
    out = ParseOutcome("firefox_history", PARSER_VERSION)
    user = ctx.get("user")
    try:
        con = _connect(path)
        tables = _tables(con)
    except sqlite3.DatabaseError as exc:
        out.fail(f"not a readable SQLite database: {exc}")
        return out
    if "moz_places" not in tables:
        out.fail("no moz_places table — not a Firefox places database")
        return out
    for r in con.execute("""SELECT v.id, v.visit_date, v.visit_type, p.url, p.title, p.visit_count
                            FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id
                            ORDER BY v.visit_date LIMIT ?""", (MAX_ROWS,)):
        ts = prtime(r["visit_date"])
        out.records.append(ArtifactRecord(
            "WEB_VISIT", f"Firefox visit: {r['title'] or ''} <{r['url']}>",
            {"browser": "Firefox", "url": r["url"], "title": r["title"], "visit_type": r["visit_type"],
             "visit_count": r["visit_count"], "visit_time": iso(ts)},
            primary_ts=ts, user=user,
            timeline=[TimelineHint(ts, "Visit", "WEB", f"Firefox: visited {r['url']}", str(r["visit_date"]), "PRTIME")] if ts else [],
        ))
    if "moz_annos" in tables and "moz_anno_attributes" in tables:
        for r in con.execute("""SELECT p.url, a.content, a.dateAdded FROM moz_annos a
                                JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id
                                JOIN moz_places p ON p.id = a.place_id
                                WHERE n.name = 'downloads/destinationFileURI'"""):
            ts = prtime(r["dateAdded"])
            out.records.append(ArtifactRecord(
                "WEB_DOWNLOAD", f"Firefox download: {r['content']} ← {r['url']}",
                {"browser": "Firefox", "url": r["url"], "target_path": r["content"], "start_time": iso(ts)},
                primary_ts=ts, user=user,
                timeline=[TimelineHint(ts, "Download", "DOWNLOAD", f"Firefox: downloaded {r['content']} from {r['url']}")] if ts else []))
    con.close()
    if not out.records:
        out.status = "EMPTY"
    return out
