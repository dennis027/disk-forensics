import base64
import csv
import io

from django.conf import settings
from django.db.models import Count, Q
from django.db.models.functions import TruncDay, TruncHour
from django.http import FileResponse, HttpResponse, StreamingHttpResponse
from django.utils.dateparse import parse_datetime
from rest_framework import mixins, permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.models import Role
from apps.audit.service import record
from apps.cases.access import assert_can_write, cases_for, get_case_or_404
from apps.common.viewsets import CaseScopedMixin, CaseScopedReadOnlyViewSet
from apps.evidence import custody
from apps.evidence.models import CustodyAction, EvidenceItem

from .models import (Artifact, ArtifactSource, FsEntry, ProcessingJob, RecoveredItem, SearchJob, SuspiciousResult,
                     TimelineEvent, Volume, YaraRuleSet)
from .pipeline import fs_for, open_source
from .runtime import JobRunner
from .serializers import (ArtifactSerializer, ArtifactSourceSerializer, FsEntryDetailSerializer, FsEntryListSerializer,
                          JobSerializer, RecoveredSerializer, SearchHitSerializer, SearchJobSerializer, SuspiciousSerializer,
                          TimelineEventSerializer, VolumeSerializer, YaraRuleSetSerializer)


def _int(v, default):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _hex_response(data: bytes, offset: int, total: int, extra=None):
    return Response({"offset": offset, "length": len(data), "total": total,
                     "data_b64": base64.b64encode(data).decode(), **(extra or {})})


def _export(request, obj_case, ev, filename, iterator, size, what):
    """Stream an export, recording audit + custody EXPORTED. Filename is generated, never evidence-derived."""
    if request.user.role == Role.AUDITOR:
        raise PermissionDenied("Auditors cannot export evidence content.")
    if size > settings.MAX_EXPORT_BYTES:
        raise ValidationError("item exceeds export size limit")
    record(request.user, "evidence.export", case=obj_case, details=what)
    custody.add_event(ev, CustodyAction.EXPORTED, request.user, to_party=str(request.user), purpose="Analyst export",
                      notes=f"{what.get('kind')}: {what.get('label')} sha256={what.get('sha256') or 'n/a'}")
    resp = StreamingHttpResponse(iterator, content_type="application/octet-stream")
    resp["Content-Disposition"] = f'attachment; filename="{filename}"'
    resp["Content-Length"] = str(size)
    resp["X-Content-Type-Options"] = "nosniff"
    return resp


class VolumeViewSet(CaseScopedReadOnlyViewSet):
    queryset = Volume.objects.select_related("evidence")
    serializer_class = VolumeSerializer
    case_lookup = "evidence__case"
    filterset_fields = ["evidence"]
    pagination_class = None


class FsEntryViewSet(CaseScopedReadOnlyViewSet):
    queryset = FsEntry.objects.all()
    filterset_fields = {"volume": ["exact"], "evidence": ["exact"], "deleted": ["exact"], "entry_type": ["exact"],
                        "extension": ["exact", "in"], "ext_mismatch": ["exact"], "hidden": ["exact"],
                        "recoverability": ["exact"], "sha256": ["exact"], "md5": ["exact"]}
    ordering_fields = ["name", "size", "created", "modified", "accessed", "path"]
    ordering = ["entry_type", "name"]

    def get_serializer_class(self):
        return FsEntryDetailSerializer if self.action == "retrieve" else FsEntryListSerializer

    def get_queryset(self):
        qs = super().get_queryset()
        p = self.request.query_params
        if p.get("parent_path") is not None:
            qs = qs.filter(parent_path=p["parent_path"])
        if p.get("q"):
            qs = qs.filter(path__icontains=p["q"])
        if p.get("anomalous") == "true":
            qs = qs.exclude(anomalies=[])
        if p.get("has_streams") == "true":
            qs = qs.exclude(streams=[])
        if p.get("modified_after"):
            qs = qs.filter(modified__gte=parse_datetime(p["modified_after"]))
        if p.get("modified_before"):
            qs = qs.filter(modified__lte=parse_datetime(p["modified_before"]))
        return qs

    @action(detail=True)
    def content(self, request, pk=None):
        fe = self.get_object()
        offset = max(0, _int(request.query_params.get("offset"), 0))
        length = min(max(1, _int(request.query_params.get("length"), 4096)), settings.MAX_HEX_READ)
        stream = request.query_params.get("stream") or None
        with open_source(fe.evidence) as src:
            fsw = fs_for(src, fe.volume)
            data = fsw.read_range(fe.meta_addr, offset, length, stream=stream)
        return _hex_response(data, offset, fe.size, {"stream": stream})

    @action(detail=True)
    def download(self, request, pk=None):
        fe = self.get_object()
        stream = request.query_params.get("stream") or None
        ev = fe.evidence
        size = next((s["size"] for s in fe.streams if s["name"] == stream), 0) if stream else fe.size

        def gen():
            with open_source(ev) as src:
                yield from fs_for(src, fe.volume).iter_content(fe.meta_addr, stream=stream)

        ext = "".join(c for c in fe.extension if c.isalnum())[:10] or "bin"
        return _export(request, ev.case, ev, f"{ev.evidence_number}_vol{fe.volume.index}_inode{fe.meta_addr}"
                                             f"{'_ads' if stream else ''}.{ext}.bin", gen(), size,
                       {"kind": "file", "label": fe.path + (f":{stream}" if stream else ""), "sha256": fe.sha256,
                        "fs_entry": fe.id})

    @action(detail=False)
    def tree(self, request):
        """Directory children for the explorer: directories first, with child counts."""
        volume = request.query_params.get("volume")
        parent = request.query_params.get("parent_path", "")
        qs = self.get_queryset().filter(volume=volume, parent_path=parent, entry_type__in=["DIR", "VIRTUAL_DIR"])
        dirs = list(qs.order_by("name").values("id", "name", "path", "deleted", "orphan"))
        paths = [d["path"] for d in dirs]
        counts = dict(FsEntry.objects.filter(volume=volume, parent_path__in=paths).values_list("parent_path")
                      .annotate(n=Count("id")).values_list("parent_path", "n"))
        for d in dirs:
            d["children"] = counts.get(d["path"], 0)
        return Response(dirs)


class RecoveredViewSet(CaseScopedReadOnlyViewSet):
    queryset = RecoveredItem.objects.select_related("evidence", "volume")
    serializer_class = RecoveredSerializer
    filterset_fields = ["evidence", "method", "confidence", "validation", "extension", "complete"]
    ordering_fields = ["image_offset", "length", "confidence"]

    @action(detail=True)
    def download(self, request, pk=None):
        ri = self.get_object()
        path = settings.DERIVED_ROOT / ri.derived_path

        def gen():
            with open(path, "rb") as fh:
                while chunk := fh.read(1024 * 1024):
                    yield chunk

        return _export(request, ri.evidence.case, ri.evidence, f"{ri.evidence.evidence_number}_{ri.method.lower()}_"
                       f"{ri.sha256[:12]}.{ri.extension or 'bin'}.bin", gen(), ri.length,
                       {"kind": "recovered", "label": ri.name, "sha256": ri.sha256, "recovered": str(ri.id)})

    @action(detail=True)
    def content(self, request, pk=None):
        ri = self.get_object()
        offset = max(0, _int(request.query_params.get("offset"), 0))
        length = min(max(1, _int(request.query_params.get("length"), 4096)), settings.MAX_HEX_READ)
        with open(settings.DERIVED_ROOT / ri.derived_path, "rb") as fh:
            fh.seek(offset)
            data = fh.read(length)
        return _hex_response(data, offset, ri.length)

    @action(detail=True)
    def preview(self, request, pk=None):
        """Inline image preview for validated images only (served with a fixed, safe content type)."""
        ri = self.get_object()
        types = {"jpg": "image/jpeg", "png": "image/png", "gif": "image/gif"}
        if ri.extension not in types or ri.validation != "VALID":
            raise ValidationError("preview available only for validated images")
        resp = FileResponse(open(settings.DERIVED_ROOT / ri.derived_path, "rb"), content_type=types[ri.extension])
        resp["Content-Security-Policy"] = "default-src 'none'"
        resp["X-Content-Type-Options"] = "nosniff"
        return resp


class ArtifactSourceViewSet(CaseScopedReadOnlyViewSet):
    queryset = ArtifactSource.objects.all()
    serializer_class = ArtifactSourceSerializer
    filterset_fields = ["evidence", "status", "parser"]


class ArtifactViewSet(CaseScopedReadOnlyViewSet):
    queryset = Artifact.objects.select_related("source", "evidence")
    serializer_class = ArtifactSerializer
    filterset_fields = {"evidence": ["exact"], "artifact_type": ["exact", "in"], "user": ["exact"], "source": ["exact"]}
    search_fields = ["summary"]
    ordering_fields = ["primary_ts", "artifact_type"]
    ordering = ["primary_ts"]

    @action(detail=False)
    def types(self, request):
        qs = self.get_queryset()
        return Response(list(qs.values("artifact_type").annotate(count=Count("id")).order_by("artifact_type")))


class TimelineViewSet(CaseScopedReadOnlyViewSet):
    queryset = TimelineEvent.objects.select_related("evidence", "artifact", "fs_entry")
    serializer_class = TimelineEventSerializer
    filterset_fields = {"evidence": ["exact"], "category": ["exact", "in"], "source_type": ["exact"],
                        "confidence": ["exact"], "user": ["exact"]}
    ordering = ["ts", "id"]

    def get_queryset(self):
        qs = super().get_queryset()
        p = self.request.query_params
        if p.get("start"):
            qs = qs.filter(ts__gte=parse_datetime(p["start"]))
        if p.get("end"):
            qs = qs.filter(ts__lte=parse_datetime(p["end"]))
        if p.get("q"):
            qs = qs.filter(description__icontains=p["q"])
        if p.get("hide_system") == "true":
            qs = qs.exclude(Q(source_type="FILESYSTEM") & (Q(fs_entry__path__istartswith="/Windows/") |
                                                          Q(fs_entry__path__istartswith="/Program Files")))
        return qs

    @action(detail=False)
    def histogram(self, request):
        qs = self.get_queryset()
        rng = qs.order_by("ts").values_list("ts", flat=True)
        first, last = rng.first(), qs.order_by("-ts").values_list("ts", flat=True).first()
        if not first:
            return Response({"buckets": [], "bucket": None})
        trunc = TruncHour if (last - first).days < 14 else TruncDay
        rows = qs.annotate(b=trunc("ts")).values("b", "category").annotate(n=Count("id")).order_by("b")
        return Response({"bucket": "hour" if trunc is TruncHour else "day", "first": first, "last": last,
                         "buckets": [{"t": r["b"], "category": r["category"], "count": r["n"]} for r in rows]})

    @action(detail=False)
    def export(self, request):
        qs = self.get_queryset()[:200000]
        fmt = request.query_params.get("format", "csv")
        case = request.query_params.get("case")
        record(request.user, "timeline.export", case=case, details={"format": fmt, "filters": dict(request.query_params)})
        if fmt == "json":
            return Response(TimelineEventSerializer(qs, many=True).data)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["timestamp_utc", "original_value", "source_format", "kind", "category", "description", "evidence",
                    "source_type", "artifact_id", "fs_entry_id", "user", "confidence", "caveats"])
        for e in qs:
            w.writerow([e.ts.isoformat(), e.ts_original, e.ts_source_format, e.ts_kind, e.category, e.description,
                        e.evidence.evidence_number, e.source_type, e.artifact_id or "", e.fs_entry_id or "", e.user,
                        e.confidence, " | ".join(e.caveats)])
        resp = HttpResponse(buf.getvalue(), content_type="text/csv")
        resp["Content-Disposition"] = 'attachment; filename="timeline.csv"'
        return resp

    @action(detail=True)
    def related(self, request, pk=None):
        """Events sharing a file path, device serial or user within ±window minutes."""
        from datetime import timedelta

        ev = self.get_object()
        window = timedelta(minutes=min(_int(request.query_params.get("minutes"), 30), 1440))
        qs = self.get_queryset().filter(ts__gte=ev.ts - window, ts__lte=ev.ts + window).exclude(pk=ev.pk)
        keys = Q()
        if ev.fs_entry_id:
            keys |= Q(fs_entry_id=ev.fs_entry_id)
        if ev.user:
            keys |= Q(user=ev.user)
        if ev.category in ("USB", "DOWNLOAD", "EXECUTION", "PERSISTENCE", "DELETION", "WEB"):
            keys |= Q(category__in=["USB", "DOWNLOAD", "EXECUTION", "PERSISTENCE", "DELETION"])
        return Response(TimelineEventSerializer(qs.filter(keys).order_by("ts")[:200], many=True).data)


class SuspiciousViewSet(CaseScopedReadOnlyViewSet):
    queryset = SuspiciousResult.objects.select_related("evidence", "verdict_by")
    serializer_class = SuspiciousSerializer
    filterset_fields = ["evidence", "assessment", "analyst_verdict"]
    ordering = ["-score"]

    @action(detail=True, methods=["post"])
    def verdict(self, request, pk=None):
        sr = self.get_object()
        assert_can_write(request.user, sr.case)
        v = request.data.get("verdict")
        note = str(request.data.get("note", ""))[:4000]
        if v not in dict(SuspiciousResult._meta.get_field("analyst_verdict").choices):
            raise ValidationError({"verdict": "invalid"})
        if v == "CONFIRMED_MALICIOUS" and len(note) < 20:
            raise ValidationError({"note": "Confirming a file as malicious requires a written justification (20+ chars)."})
        sr.analyst_verdict, sr.verdict_by, sr.verdict_note = v, request.user, note
        sr.save()
        record(request.user, "suspicious.verdict", obj=sr, case=sr.case, details={"verdict": v, "path": sr.path})
        return Response(SuspiciousSerializer(sr).data)

    @action(detail=True, methods=["post"])
    def reputation(self, request, pk=None):
        sr = self.get_object()
        assert_can_write(request.user, sr.case)
        if not settings.VIRUSTOTAL_API_KEY:
            raise ValidationError("VirusTotal lookups are disabled (no VT_API_KEY configured).")
        from .enrich import vt_lookup

        job = JobRunner.create(sr.case, sr.evidence, "VT_LOOKUP", request.user)
        vt_lookup.apply_async(args=[str(sr.id), str(job.job.id)], queue="enrich")
        record(request.user, "suspicious.vt_lookup", obj=sr, case=sr.case, details={"sha256": sr.sha256})
        return Response({"job": str(job.job.id)}, status=status.HTTP_202_ACCEPTED)


class CanManageYara(permissions.BasePermission):
    def has_permission(self, request, view):
        if request.method in permissions.SAFE_METHODS:
            return request.user.is_authenticated
        return request.user.is_authenticated and (request.user.is_platform_admin or request.user.role == Role.LEAD)


class YaraRuleSetViewSet(viewsets.ModelViewSet):
    queryset = YaraRuleSet.objects.all().order_by("name")
    serializer_class = YaraRuleSetSerializer
    permission_classes = [CanManageYara]

    def perform_create(self, serializer):
        import hashlib

        obj = serializer.save(created_by=self.request.user, sha256=hashlib.sha256(serializer.validated_data["source"].encode()).hexdigest())
        record(self.request.user, "yara.create", obj=obj, details={"sha256": obj.sha256})

    def perform_update(self, serializer):
        import hashlib

        inst = serializer.instance
        src = serializer.validated_data.get("source", inst.source)
        sha = hashlib.sha256(src.encode()).hexdigest()
        obj = serializer.save(sha256=sha, version=inst.version + (1 if sha != inst.sha256 else 0))
        record(self.request.user, "yara.update", obj=obj, details={"version": obj.version, "sha256": sha})

    def perform_destroy(self, instance):
        if instance.builtin:
            raise ValidationError("Built-in rules can be disabled but not deleted.")
        record(self.request.user, "yara.delete", obj=instance)
        instance.delete()

    @action(detail=False, methods=["post"])
    def test(self, request):
        """Compile a rule and optionally run it against one file entry the user can access."""
        import yara

        src = request.data.get("source", "")
        try:
            rules = yara.compile(source=src)
        except yara.SyntaxError as exc:
            return Response({"compiled": False, "error": str(exc)})
        out = {"compiled": True}
        fe_id = request.data.get("fs_entry")
        if fe_id:
            fe = FsEntry.objects.filter(pk=fe_id, case__in=cases_for(request.user)).select_related("evidence", "volume").first()
            if not fe:
                raise ValidationError({"fs_entry": "not found"})
            with open_source(fe.evidence) as s:
                data = fs_for(s, fe.volume).read_content(fe.meta_addr, 64 * 1024 * 1024)
            from dfengine.suspicious import yara_scan

            out["matches"] = yara_scan(rules, data)
        return Response(out)


class JobViewSet(CaseScopedReadOnlyViewSet):
    queryset = ProcessingJob.objects.select_related("evidence")
    serializer_class = JobSerializer
    filterset_fields = ["evidence", "status", "job_type", "parent"]


class SearchViewSet(CaseScopedMixin, mixins.CreateModelMixin, mixins.ListModelMixin, mixins.RetrieveModelMixin,
                    viewsets.GenericViewSet):
    queryset = SearchJob.objects.all().order_by("-created_at")
    serializer_class = SearchJobSerializer
    filterset_fields = ["evidence"]

    def get_queryset(self):
        return self.scoped(self.queryset.all())

    def perform_create(self, serializer):
        case = serializer.validated_data["case"]
        if case not in cases_for(self.request.user):
            raise PermissionDenied()
        if self.request.user.role == Role.AUDITOR:
            raise PermissionDenied()
        runner = JobRunner.create(case, serializer.validated_data["evidence"], "SEARCH", self.request.user,
                                  params={"query": serializer.validated_data["query"]})
        sj = serializer.save(created_by=self.request.user, job=runner.job,
                             encodings=serializer.validated_data.get("encodings") or ["ascii", "utf-16le"])
        from .tasks import run_search

        run_search.apply_async(args=[str(sj.id), str(runner.job.id), self.request.user.id], queue="forensic")
        record(self.request.user, "search.create", obj=sj, case=case, details={"query": sj.query, "mode": sj.mode})

    @action(detail=True)
    def hits(self, request, pk=None):
        sj = self.get_object()
        page = self.paginate_queryset(sj.hits.select_related("fs_entry").all())
        return self.get_paginated_response(SearchHitSerializer(page, many=True).data)


class DashboardView(APIView):
    def get(self, request):
        case = get_case_or_404(request.user, request.query_params.get("case"))
        evq = EvidenceItem.objects.filter(case=case)
        fe = FsEntry.objects.filter(case=case)
        sus = SuspiciousResult.objects.filter(case=case)
        return Response({
            "evidence": list(evq.values("id", "evidence_number", "label", "integrity_status", "analysis_status",
                                        "media_size", "fmt", "is_synthetic")),
            "files": fe.filter(entry_type="FILE").count(),
            "deleted": fe.filter(deleted=True, entry_type="FILE").count(),
            "recoverable": fe.filter(recoverability__in=["RECOVERABLE", "RESIDENT"]).count(),
            "recovered": RecoveredItem.objects.filter(case=case).values("method").annotate(n=Count("id")),
            "artifacts": Artifact.objects.filter(case=case).values("artifact_type").annotate(n=Count("id")).order_by("-n"),
            "artifact_parse_status": ArtifactSource.objects.filter(case=case).values("status").annotate(n=Count("id")),
            "suspicious": sus.values("assessment").annotate(n=Count("id")),
            "top_suspicious": SuspiciousSerializer(sus.order_by("-score")[:5], many=True).data,
            "timeline_events": TimelineEvent.objects.filter(case=case).count(),
            "timeline_by_category": TimelineEvent.objects.filter(case=case).values("category").annotate(n=Count("id")),
            "file_types": list(fe.filter(entry_type="FILE").exclude(signature="").values("signature")
                               .annotate(n=Count("id")).order_by("-n")[:12]),
            "anomalies": fe.exclude(anomalies=[]).count(),
            "ext_mismatches": fe.filter(ext_mismatch=True).count(),
            "jobs_running": ProcessingJob.objects.filter(case=case, status__in=["QUEUED", "RUNNING"]).count(),
        })


class CorrelationView(APIView):
    """Cross-artifact correlations computed from extracted evidence (no inference beyond matching values)."""

    def get(self, request):
        case = get_case_or_404(request.user, request.query_params.get("case"))
        arts = Artifact.objects.filter(case=case)
        vols = list(Volume.objects.filter(evidence__case=case).exclude(fs_serial="").select_related("evidence"))
        out = []
        # 1. Removable volumes referenced by LNK files ↔ evidence volumes with the same serial
        for lnk in arts.filter(artifact_type="LNK", data__drive_type="removable"):
            serial = lnk.data.get("volume_serial")
            match = [v for v in vols if v.fs_serial == serial]
            out.append({"kind": "LNK_TO_REMOVABLE_VOLUME", "strength": "STRONG" if match else "WEAK",
                        "summary": f"Shortcut to {lnk.data.get('local_path')} on removable volume {serial}"
                                   + (f" — matches {match[0].evidence.evidence_number} volume {match[0].index}" if match else
                                      " — no acquired volume with this serial"),
                        "refs": [{"type": "artifact", "id": lnk.id}] + [{"type": "volume", "id": str(v.id)} for v in match]})
        # 2. USB device serials seen in SYSTEM ↔ MountedDevices / portable devices / EMDMgmt
        devices = list(arts.filter(artifact_type="USB_DEVICE"))
        for d in devices:
            serial = (d.data.get("serial") or "").split("&")[0]
            related = [a for a in arts.filter(artifact_type__in=["MOUNTED_DEVICE", "PORTABLE_DEVICE", "USB_VOLUME"])
                       if (a.data.get("usb_serial") or "").split("&")[0] == serial]
            vol_serials = {a.data.get("volume_serial") for a in related if a.data.get("volume_serial")}
            ev_match = [v for v in vols if v.fs_serial in vol_serials]
            out.append({"kind": "USB_DEVICE_HISTORY", "strength": "STRONG" if related else "INFO",
                        "summary": f"{d.data.get('friendly_name') or d.data.get('product')} serial {serial}: "
                                   f"{len(related)} related registry record(s)"
                                   + (f"; volume serial(s) {', '.join(sorted(vol_serials))}" if vol_serials else "")
                                   + (f"; matches acquired volume in {ev_match[0].evidence.evidence_number}" if ev_match else ""),
                        "refs": [{"type": "artifact", "id": d.id}] + [{"type": "artifact", "id": a.id} for a in related]
                        + [{"type": "volume", "id": str(v.id)} for v in ev_match]})
        # 3. Downloads ↔ files on disk ↔ suspicious results ↔ persistence
        for dl in arts.filter(artifact_type="WEB_DOWNLOAD"):
            from .pipeline import _windows_to_fs_path

            p = _windows_to_fs_path(dl.data.get("target_path") or "")
            fe = FsEntry.objects.filter(case=case, path__iexact=p).first() if p else None
            sr = SuspiciousResult.objects.filter(case=case, fs_entry=fe).first() if fe else None
            same_hash = list(FsEntry.objects.filter(case=case, sha256=fe.sha256).exclude(pk=fe.pk)[:10]) if fe and fe.sha256 else []
            refs_ = [{"type": "artifact", "id": dl.id}]
            if fe:
                refs_.append({"type": "fsentry", "id": fe.id})
            if sr:
                refs_.append({"type": "suspiciousresult", "id": str(sr.id)})
            refs_ += [{"type": "fsentry", "id": x.id} for x in same_hash]
            out.append({"kind": "DOWNLOAD_TO_FILE", "strength": "STRONG" if fe else "WEAK",
                        "summary": f"Downloaded {dl.data.get('target_path')} from {dl.data.get('url')}"
                                   + (" — file present on disk" if fe and not fe.deleted else " — file deleted" if fe else " — file not found")
                                   + (f"; {len(same_hash)} copy(ies) with identical SHA-256 elsewhere: "
                                      + ", ".join(x.path for x in same_hash) if same_hash else "")
                                   + (f"; suspicious-file score {sr.score}" if sr else ""),
                        "refs": refs_})
        # 4. Identical hashes across evidence items (e.g. file copied to USB)
        dupes = (FsEntry.objects.filter(case=case, entry_type="FILE").exclude(sha256="").values("sha256")
                 .annotate(n=Count("id"), evs=Count("evidence", distinct=True)).filter(evs__gt=1)[:50])
        for d in dupes:
            items = list(FsEntry.objects.filter(case=case, sha256=d["sha256"]).select_related("evidence")[:10])
            out.append({"kind": "SAME_FILE_ACROSS_EVIDENCE", "strength": "STRONG",
                        "summary": "Identical content (SHA-256 " + d["sha256"][:16] + "…) in: "
                                   + "; ".join(f"{i.evidence.evidence_number}:{i.path}{' (deleted)' if i.deleted else ''}" for i in items),
                        "refs": [{"type": "fsentry", "id": i.id} for i in items]})
        # 5. Recycle bin records ↔ original file names
        for rb in arts.filter(artifact_type="RECYCLE_BIN"):
            out.append({"kind": "RECYCLE_BIN", "strength": "STRONG" if rb.data.get("r_present") else "INFO",
                        "summary": f"{rb.data.get('original_path')} deleted {rb.data.get('deleted_at')}"
                                   + (" — content still present as " + rb.data.get("r_file") if rb.data.get("r_present") else
                                      " — $R content file no longer present"),
                        "refs": [{"type": "artifact", "id": rb.id}] + ([{"type": "fsentry", "id": rb.data["r_entry_id"]}]
                                                                       if rb.data.get("r_entry_id") else [])})
        return Response(out)


class HealthView(APIView):
    permission_classes = [permissions.AllowAny]

    def get(self, request):
        from django.db import connection

        from dfengine import tool_versions

        checks = {}
        try:
            connection.ensure_connection()
            checks["database"] = "ok"
        except Exception as exc:
            checks["database"] = f"error: {exc}"
        if settings.INPROCESS_TASKS:
            checks["redis"] = "not used (in-process tasks)"
        else:
            try:
                import redis

                redis.Redis.from_url(settings.REDIS_URL, socket_timeout=2).ping()
                checks["redis"] = "ok"
            except Exception as exc:
                checks["redis"] = f"error: {exc}"
        checks["evidence_store_writable_by_api"] = _writable(settings.EVIDENCE_ROOT)
        ok = checks["database"] == "ok" and (settings.INPROCESS_TASKS or checks["redis"] == "ok")
        body = {"status": "ok" if ok else "degraded"}
        # Details (versions, error text) only for signed-in users; anonymous probes get the status alone.
        if getattr(request, "user", None) is not None and request.user.is_authenticated:
            body.update(checks=checks, tools=tool_versions())
        return Response(body, status=200 if ok else 503)


def _writable(path):
    import os

    return os.access(path, os.W_OK) if path.exists() else None

