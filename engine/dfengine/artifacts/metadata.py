"""Document, image, email and archive metadata."""

from __future__ import annotations

import email
import email.policy
import io
import mailbox
import re
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone

from ..timeutil import iso, parse_iso
from . import ArtifactRecord, ParseOutcome, TimelineHint

PARSER_VERSION = "1.0"
MAX_ZIP_MEMBERS = 10_000


def _ctx(ctx):
    return ctx or {}


def parse_exif(data: bytes, ctx=None) -> ParseOutcome:
    out = ParseOutcome("exif", PARSER_VERSION)
    try:
        import exifread

        tags = exifread.process_file(io.BytesIO(data), details=False)
    except Exception as exc:
        out.fail(f"EXIF parse error: {exc}")
        return out
    if not tags:
        out.status = "EMPTY"
        return out
    keep = {}
    for k, v in tags.items():
        if k.startswith(("Image ", "EXIF DateTime", "EXIF LensModel", "GPS ", "EXIF BodySerialNumber")) or k in (
                "EXIF ExifImageWidth", "EXIF ExifImageLength"):
            keep[k] = str(v)[:300]
    taken = None
    raw = keep.get("EXIF DateTimeOriginal") or keep.get("Image DateTime")
    if raw:
        try:
            # EXIF times carry no zone; reported as-is and flagged.
            taken = datetime.strptime(raw, "%Y:%m:%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    gps = None
    if "GPS GPSLatitude" in keep and "GPS GPSLongitude" in keep:
        gps = _gps(tags)
    rec = {"tags": keep, "camera": " ".join(filter(None, [keep.get("Image Make"), keep.get("Image Model")])) or None,
           "taken": raw, "taken_timezone": "unspecified (EXIF local time)", "gps": gps,
           "software": keep.get("Image Software")}
    name = _ctx(ctx).get("name", "image")
    out.records.append(ArtifactRecord(
        "EXIF", f"{name}: {rec['camera'] or 'unknown camera'}" + (f", taken {raw}" if raw else "") + (f", GPS {gps}" if gps else ""),
        rec, primary_ts=taken,
        timeline=[TimelineHint(taken, "EXIF DateTimeOriginal (local, zone unknown)", "FILE", f"Photo {name} taken", raw, "EXIF")] if taken else []))
    return out


def _gps(tags):
    try:
        def conv(vals):
            d, m, s = [float(x.num) / float(x.den) for x in vals.values]
            return d + m / 60 + s / 3600
        lat = conv(tags["GPS GPSLatitude"]) * (-1 if str(tags.get("GPS GPSLatitudeRef")) == "S" else 1)
        lon = conv(tags["GPS GPSLongitude"]) * (-1 if str(tags.get("GPS GPSLongitudeRef")) == "W" else 1)
        return {"lat": round(lat, 6), "lon": round(lon, 6)}
    except Exception:
        return None


_PDF_DATE = re.compile(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([Zz+\-])?(\d{2})?'?(\d{2})?")


def _pdf_date(s):
    if not s:
        return None
    m = _PDF_DATE.match(str(s))
    if not m:
        return None
    y, mo, d, h, mi, se, sign, th, tm = m.groups()
    from datetime import timedelta

    dt = datetime(int(y), int(mo or 1), int(d or 1), int(h or 0), int(mi or 0), int(se or 0), tzinfo=timezone.utc)
    if sign in ("+", "-") and th:
        off = timedelta(hours=int(th), minutes=int(tm or 0))
        dt = dt - off if sign == "+" else dt + off
    return dt


def parse_pdf(data: bytes, ctx=None) -> ParseOutcome:
    out = ParseOutcome("pdf_meta", PARSER_VERSION)
    try:
        from pypdf import PdfReader

        r = PdfReader(io.BytesIO(data), strict=False)
        info = r.metadata or {}
        pages = len(r.pages)
        encrypted = r.is_encrypted
    except Exception as exc:
        out.fail(f"PDF parse error: {exc}")
        return out
    fields = {k.lstrip("/"): str(v)[:500] for k, v in dict(info).items()}
    created, modified = _pdf_date(fields.get("CreationDate")), _pdf_date(fields.get("ModDate"))
    rec = {"info": fields, "pages": pages, "encrypted": encrypted, "author": fields.get("Author"),
           "creator_tool": fields.get("Creator"), "producer": fields.get("Producer"),
           "created": iso(created), "modified": iso(modified)}
    name = _ctx(ctx).get("name", "document.pdf")
    hints = [TimelineHint(t, k, "FILE", f"PDF {name}: {k.lower()} (embedded metadata)", raw or "", "PDF_DATE") for k, t, raw in
             (("Document Created", created, fields.get("CreationDate")), ("Document Modified", modified, fields.get("ModDate")))
             if t]
    out.records.append(ArtifactRecord("DOCUMENT_METADATA", f"{name}: author {rec['author'] or '?'}, {pages} page(s)", rec,
                                      primary_ts=created, timeline=hints))
    return out


CP = "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}"
DC = "{http://purl.org/dc/elements/1.1/}"
DCT = "{http://purl.org/dc/terms/}"
EP = "{http://schemas.openxmlformats.org/officeDocument/2006/extended-properties}"


def parse_ooxml(data: bytes, ctx=None) -> ParseOutcome:
    out = ParseOutcome("ooxml_meta", PARSER_VERSION)
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        core = ET.fromstring(zf.read("docProps/core.xml")) if "docProps/core.xml" in zf.namelist() else None
        app = ET.fromstring(zf.read("docProps/app.xml")) if "docProps/app.xml" in zf.namelist() else None
    except Exception as exc:
        out.fail(f"OOXML parse error: {exc}")
        return out
    rec = {}
    if core is not None:
        rec.update({
            "title": core.findtext(f"{DC}title"), "creator": core.findtext(f"{DC}creator"),
            "last_modified_by": core.findtext(f"{CP}lastModifiedBy"), "revision": core.findtext(f"{CP}revision"),
            "created": core.findtext(f"{DCT}created"), "modified": core.findtext(f"{DCT}modified"),
            "last_printed": core.findtext(f"{CP}lastPrinted"),
        })
    if app is not None:
        rec.update({"application": app.findtext(f"{EP}Application"), "company": app.findtext(f"{EP}Company"),
                    "total_edit_minutes": app.findtext(f"{EP}TotalTime")})
    if not rec:
        out.status = "EMPTY"
        return out
    name = _ctx(ctx).get("name", "document")
    created, modified = parse_iso(rec.get("created")), parse_iso(rec.get("modified"))
    hints = [TimelineHint(t, k, "FILE", f"{name}: {k.lower()} (embedded metadata, by {who or '?'})", raw or "", "ISO8601")
             for k, t, who, raw in (("Document Created", created, rec.get("creator"), rec.get("created")),
                                    ("Document Modified", modified, rec.get("last_modified_by"), rec.get("modified"))) if t]
    out.records.append(ArtifactRecord(
        "DOCUMENT_METADATA", f"{name}: created by {rec.get('creator') or '?'}, last modified by {rec.get('last_modified_by') or '?'}",
        rec, primary_ts=modified or created, timeline=hints))
    return out


def parse_ole(data: bytes, ctx=None) -> ParseOutcome:
    out = ParseOutcome("ole_meta", PARSER_VERSION)
    try:
        import olefile

        ole = olefile.OleFileIO(io.BytesIO(data))
        meta = ole.get_metadata()
    except Exception as exc:
        out.fail(f"OLE parse error: {exc}")
        return out
    rec = {}
    for attr in ("title", "subject", "author", "last_saved_by", "company", "creating_application",
                 "create_time", "last_saved_time", "last_printed", "revision_number"):
        v = getattr(meta, attr, None)
        if isinstance(v, bytes):
            v = v.decode("cp1252", "replace")
        if isinstance(v, datetime):
            v = v.replace(tzinfo=timezone.utc).isoformat()
        if v not in (None, b"", ""):
            rec[attr] = v
    rec["has_macros"] = any("vba" in "/".join(e).lower() for e in ole.listdir())
    name = _ctx(ctx).get("name", "document")
    created = parse_iso(rec.get("create_time")) if isinstance(rec.get("create_time"), str) else None
    out.records.append(ArtifactRecord("DOCUMENT_METADATA", f"{name}: author {rec.get('author') or '?'}"
                                      + (" — contains VBA macros" if rec["has_macros"] else ""), rec, primary_ts=created))
    return out


def _email_record(msg, name) -> ArtifactRecord:
    attachments = []
    for part in msg.walk():
        fn = part.get_filename()
        if fn:
            payload = part.get_payload(decode=True) or b""
            attachments.append({"filename": fn, "size": len(payload), "content_type": part.get_content_type()})
    date = None
    try:
        from email.utils import parsedate_to_datetime

        date = parsedate_to_datetime(msg.get("Date")) if msg.get("Date") else None
        if date and date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        date = date.astimezone(timezone.utc) if date else None
    except Exception:
        date = None
    rec = {"from": msg.get("From"), "to": msg.get("To"), "cc": msg.get("Cc"), "subject": msg.get("Subject"),
           "date": msg.get("Date"), "message_id": msg.get("Message-ID"), "attachments": attachments,
           "received": msg.get_all("Received", [])[:10]}
    return ArtifactRecord("EMAIL", f"Email “{rec['subject']}” from {rec['from']} to {rec['to']}"
                          + (f" ({len(attachments)} attachment(s))" if attachments else ""), rec, primary_ts=date,
                          timeline=[TimelineHint(date, "Email Date header", "WEB",
                                                 f"Email “{rec['subject']}” {rec['from']} → {rec['to']}")] if date else [])


def parse_email(data: bytes, ctx=None) -> ParseOutcome:
    out = ParseOutcome("email", PARSER_VERSION)
    name = _ctx(ctx).get("name", "")
    try:
        if name.lower().endswith(".mbox") or data.startswith(b"From "):
            with tempfile.NamedTemporaryFile(suffix=".mbox") as tmp:
                tmp.write(data)
                tmp.flush()
                for i, msg in enumerate(mailbox.mbox(tmp.name)):
                    if i >= 10_000:
                        out.warn("mbox message limit reached")
                        break
                    out.records.append(_email_record(msg, name))
        else:
            msg = email.message_from_bytes(data, policy=email.policy.compat32)
            if not (msg.get("From") or msg.get("Subject")):
                out.fail("no RFC 5322 headers found")
                return out
            out.records.append(_email_record(msg, name))
    except Exception as exc:
        out.fail(f"email parse error: {exc}")
    return out


def parse_zip(data: bytes, ctx=None) -> ParseOutcome:
    """List archive members without extracting (no decompression-bomb exposure)."""
    out = ParseOutcome("zip_listing", PARSER_VERSION)
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()
    except Exception as exc:
        out.fail(f"ZIP parse error: {exc}")
        return out
    members, total_unc = [], 0
    for zi in infos[:MAX_ZIP_MEMBERS]:
        total_unc += zi.file_size
        members.append({"name": zi.filename, "size": zi.file_size, "compressed": zi.compress_size,
                        "modified": "%04d-%02d-%02d %02d:%02d:%02d" % zi.date_time,
                        "encrypted": bool(zi.flag_bits & 1)})
    if len(infos) > MAX_ZIP_MEMBERS:
        out.warn(f"archive has {len(infos)} members; first {MAX_ZIP_MEMBERS} listed")
    ratio = (total_unc / max(1, len(data)))
    rec = {"member_count": len(infos), "members": members, "total_uncompressed": total_unc,
           "compression_ratio": round(ratio, 1), "possible_decompression_bomb": ratio > 200,
           "encrypted_members": sum(1 for m in members if m["encrypted"])}
    name = _ctx(ctx).get("name", "archive.zip")
    out.records.append(ArtifactRecord("ARCHIVE", f"{name}: {len(infos)} member(s)"
                                      + (", encrypted" if rec["encrypted_members"] else ""), rec))
    return out
