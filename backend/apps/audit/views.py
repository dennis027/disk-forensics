from rest_framework import permissions, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from .models import AuditEntry
from .serializers import AuditEntrySerializer
from .service import verify_chain


class CanViewAudit(permissions.BasePermission):
    def has_permission(self, request, view):
        u = request.user
        return u.is_authenticated and (u.is_platform_admin or u.is_auditor)


class AuditViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = AuditEntrySerializer
    permission_classes = [CanViewAudit]
    queryset = AuditEntry.objects.all().order_by("-seq")
    filterset_fields = ["action", "case_id", "actor", "object_type", "object_id"]
    search_fields = ["action", "object_repr", "actor_name"]

    @action(detail=False)
    def verify(self, request):
        return Response(verify_chain())
