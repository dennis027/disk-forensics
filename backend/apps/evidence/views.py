import base64
import re
import uuid
from pathlib import Path

from django.conf import settings
from django.db import transaction
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.analysis.runtime import JobRunner
from apps.audit.service import record
from apps.cases.access import assert_can_manage, assert_can_write, cases_for
from apps.common.safepath import UnsafePath, contained
from apps.common.viewsets import CaseScopedMixin

from . import custody
from .models import CustodyAction, EvidenceItem, HashPhase
from .serializers import CustodySerializer, EvidenceSerializer, HashRecordSerializer

ALLOWED_EXT = re.compile(r"\.(e\d{2}|e[a-z]{2}|ex01|raw|dd|img|bin|\d{3}|aff4)$", re.I)
SAFE_NAME = re.compile(r"^[A-Za-z0-9._ ()-]{1,200}$")


def _check_name(name: str):
    base = Path(name).name
    if base != name or not SAFE_NAME.match(base) or base.startswith("."):
        raise ValidationError({"files": f"unsafe file name: {name!r}"})
    if not ALLOWED_EXT.search(base):
        raise ValidationError({"files": f"unsupported evidence file type: {name!r} (E01, RAW, DD, IMG, AFF4)"})
    return base


class EvidenceViewSet(CaseScopedMixin, viewsets.ModelViewSet):
    serializer_class = EvidenceSerializer
    parser_classes = [MultiPartParser, FormParser, JSONParser]
    filterset_fields = ["integrity_status", "kind", "is_synthetic"]
    search_fields = ["evidence_number", "label"]
    http_method_names = ["get", "post", "patch", "head", "options"]

    def get_queryset(self):
        return self.scoped(EvidenceItem.objects.select_related("registered_by").prefetch_related("segments"))

    def create(self, request, *args, **kwargs):
        """Register evidence and queue ingest. Either multipart `files` (upload) or `import_paths` (operator drop folder)."""
        case = self.case_from_request()
        assert_can_manage(request.user, case)
        files = request.FILES.getlist("files")
        import_paths = request.data.getlist("import_paths") if hasattr(request.data, "getlist") else request.data.get("import_paths")
        if bool(files) == bool(import_paths):
            raise ValidationError("Provide either uploaded files or import paths.")
        s = EvidenceSerializer(data=request.data)
        s.is_valid(raise_exception=True)
        number = request.data.get("evidence_number") or f"{case.case_number}-E{case.evidence.count() + 1:03d}"
        if EvidenceItem.objects.filter(evidence_number=number).exists():
            raise ValidationError({"evidence_number": "already in use"})
        if files:
            batch = settings.INCOMING_ROOT / uuid.uuid4().hex
            batch.mkdir(parents=True, mode=0o700)
            rel = []
            for f in files:
                name = _check_name(f.name)
                if f.size > settings.MAX_UPLOAD_BYTES:
                    raise ValidationError({"files": "file exceeds size limit"})
                with open(batch / name, "xb") as out:
                    for chunk in f.chunks(4 * 1024 * 1024):
                        out.write(chunk)
                rel.append(f"{batch.name}/{name}")
            source = {"kind": "upload", "paths": rel}
        else:
            paths = [import_paths] if isinstance(import_paths, str) else list(import_paths)
            for p in paths:
                _check_name(Path(p).name)
                try:
                    if not contained(settings.IMPORT_ROOT, p).is_file():
                        raise ValidationError({"import_paths": f"not found: {p}"})
                except UnsafePath:
                    raise ValidationError({"import_paths": f"path outside the import folder: {p}"})
            source = {"kind": "import", "paths": paths}
        source["then_analyze"] = str(request.data.get("analyze", "true")).lower() in ("1", "true", "yes")
        with transaction.atomic():
            ev = s.save(case=case, evidence_number=number, registered_by=request.user)
            custody.add_event(ev, CustodyAction.REGISTERED, request.user, from_party=ev.acquired_by or "",
                              to_party=str(request.user), purpose="Registered in case " + case.case_number,
                              notes=f"Source: {source['kind']}; acquisition tool: {ev.acquisition_tool or 'n/a'}")
            if ev.acquired_at:
                custody.add_event(ev, CustodyAction.ACQUIRED, request.user, occurred_at=ev.acquired_at,
                                  from_party=f"{ev.source_make} {ev.source_model} {ev.source_serial}".strip(),
                                  to_party=ev.acquired_by, notes=ev.acquisition_method)
            runner = JobRunner.create(case, ev, "INGEST", request.user, params={"source_kind": source["kind"]})
        record(request.user, "evidence.register", obj=ev, details={"number": number, "source": source["kind"]})
        from .tasks import ingest_evidence

        transaction.on_commit(lambda: ingest_evidence.apply_async(
            args=[str(ev.id), source, str(runner.job.id), request.user.id], queue="ingest"))
        return Response(EvidenceSerializer(ev).data, status=status.HTTP_201_CREATED)

    def partial_update(self, request, *args, **kwargs):
        ev = self.get_object()
        assert_can_manage(request.user, ev.case)
        editable = {"label", "description", "acquisition_notes"}
        if set(request.data) - editable:
            raise ValidationError("Only label, description and acquisition notes can be edited after registration.")
        resp = super().partial_update(request, *args, **kwargs)
        record(request.user, "evidence.update", obj=ev, details=dict(request.data))
        return resp

    @action(detail=True, methods=["post"])
    def verify(self, request, pk=None):
        ev = self.get_object()
        assert_can_write(request.user, ev.case)
        runner = JobRunner.create(ev.case, ev, "VERIFY", request.user)
        from .tasks import verify_evidence

        verify_evidence.apply_async(args=[str(ev.id), str(runner.job.id), request.user.id, HashPhase.MANUAL], queue="forensic")
        record(request.user, "evidence.verify_requested", obj=ev)
        return Response({"job": str(runner.job.id)}, status=status.HTTP_202_ACCEPTED)

    @action(detail=True, methods=["post"])
    def analyze(self, request, pk=None):
        from apps.analysis.tasks import STAGE_FUNCS, run_full_analysis, run_stage

        ev = self.get_object()
        assert_can_write(request.user, ev.case)
        if not ev.store_dir:
            raise ValidationError("Evidence has not been ingested yet.")
        stage = request.data.get("stage")
        if stage:
            if stage not in STAGE_FUNCS:
                raise ValidationError({"stage": "unknown stage"})
            runner = JobRunner.create(ev.case, ev, stage, request.user)
            run_stage.apply_async(args=[str(ev.id), stage, str(runner.job.id), request.user.id], queue="forensic")
        else:
            runner = JobRunner.create(ev.case, ev, "FULL_ANALYSIS", request.user)
            run_full_analysis.apply_async(args=[str(ev.id), str(runner.job.id), request.user.id], queue="forensic")
        record(request.user, "analysis.requested", obj=ev, details={"stage": stage or "FULL"})
        return Response({"job": str(runner.job.id)}, status=status.HTTP_202_ACCEPTED)

    @action(detail=True)
    def hashes(self, request, pk=None):
        return Response(HashRecordSerializer(self.get_object().hashes.order_by("created_at"), many=True).data)

    @action(detail=True, methods=["get", "post"])
    def custody(self, request, pk=None):
        ev = self.get_object()
        if request.method == "POST":
            assert_can_manage(request.user, ev.case)
            action_ = request.data.get("action")
            if action_ not in (CustodyAction.TRANSFERRED, CustodyAction.CHECKED_OUT, CustodyAction.RETURNED,
                               CustodyAction.SEALED, CustodyAction.RELEASED):
                raise ValidationError({"action": "only transfer/check-out/return/seal/release can be recorded manually"})
            e = custody.add_event(ev, action_, request.user, **{k: str(request.data.get(k, ""))[:300] for k in
                                                                ("from_party", "to_party", "location", "purpose", "notes")})
            record(request.user, "custody.event", obj=ev, details={"action": action_, "seq": e.seq})
            return Response(CustodySerializer(e).data, status=status.HTTP_201_CREATED)
        return Response({"events": CustodySerializer(ev.custody.order_by("seq"), many=True).data,
                         "chain": custody.verify(ev)})

    @action(detail=True)
    def bytes(self, request, pk=None):
        """Raw image bytes for the hex/sector viewer (read-only, size-capped)."""
        from apps.analysis.pipeline import open_source
        from apps.analysis.tasks import _region_for

        ev = self.get_object()
        try:
            offset = int(request.query_params.get("offset", 0))
            length = min(int(request.query_params.get("length", 4096)), settings.MAX_HEX_READ)
        except ValueError:
            raise ValidationError("offset/length must be integers")
        if offset < 0 or length <= 0:
            raise ValidationError("offset must be >= 0 and length > 0")
        with open_source(ev) as src:
            data = src.read(offset, length)
            size = src.size
        vol, fe, region = _region_for(ev, offset)
        return Response({"offset": offset, "length": len(data), "media_size": size, "sector_size": ev.sector_size,
                         "data_b64": base64.b64encode(data).decode(), "region": region,
                         "volume": {"id": str(vol.id), "index": vol.index, "fs_type": vol.fs_type} if vol else None,
                         "fs_entry": {"id": fe.id, "path": fe.path} if fe else None})


class ImportSourcesView(APIView):
    """List files available in the operator import folder (read-only mount)."""

    def get(self, request):
        if request.user.role == "AUDITOR":
            raise PermissionDenied()
        root = settings.IMPORT_ROOT
        out = []
        if root.exists():
            for p in sorted(root.rglob("*")):
                if p.is_file() and not p.is_symlink() and ALLOWED_EXT.search(p.name) and len(p.relative_to(root).parts) <= 4:
                    out.append({"path": str(p.relative_to(root)), "size": p.stat().st_size})
        return Response(out[:500])
