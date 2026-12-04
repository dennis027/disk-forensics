from django.conf import settings
from django.http import FileResponse
from rest_framework import mixins, serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response

from apps.analysis.runtime import JobRunner
from apps.audit.service import record
from apps.cases.access import cases_for
from apps.common.viewsets import CaseScopedMixin

from .models import Report


class ReportSerializer(serializers.ModelSerializer):
    generated_by_name = serializers.CharField(source="generated_by.__str__", read_only=True)

    class Meta:
        model = Report
        fields = ["id", "case", "title", "fmt", "status", "generated_by_name", "template_version", "options", "sha256",
                  "size", "snapshot", "error", "job", "created_at"]
        read_only_fields = ["status", "template_version", "sha256", "size", "snapshot", "error", "job"]

    def validate_options(self, v):
        allowed = {"conclusions", "methodology", "timeline_start", "timeline_end", "include_notes"}
        return {k: v[k] for k in v if k in allowed}


class ReportViewSet(CaseScopedMixin, mixins.CreateModelMixin, mixins.ListModelMixin, mixins.RetrieveModelMixin,
                    viewsets.GenericViewSet):
    serializer_class = ReportSerializer

    def get_queryset(self):
        return self.scoped(Report.objects.select_related("generated_by"))

    def perform_create(self, serializer):
        case = serializer.validated_data["case"]
        if case not in cases_for(self.request.user):
            raise PermissionDenied()
        if self.request.user.role == "AUDITOR":
            raise PermissionDenied("Auditors cannot generate reports.")
        runner = JobRunner.create(case, None, "REPORT", self.request.user)
        rep = serializer.save(generated_by=self.request.user, job=runner.job)
        from .tasks import generate_report

        generate_report.apply_async(args=[str(rep.id), str(runner.job.id)], queue="default")

    @action(detail=True)
    def download(self, request, pk=None):
        rep = self.get_object()
        if rep.status != "READY":
            return Response({"detail": "report not ready"}, status=status.HTTP_409_CONFLICT)
        record(request.user, "report.download", obj=rep, case=rep.case)
        ctype = "application/pdf" if rep.fmt == "PDF" else "text/html; charset=utf-8"
        resp = FileResponse(open(settings.DERIVED_ROOT / rep.derived_path, "rb"), content_type=ctype)
        resp["Content-Disposition"] = f'attachment; filename="{rep.case.case_number}_report.{rep.fmt.lower()}"'
        resp["X-Report-SHA256"] = rep.sha256
        resp["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
        return resp
