from django.db.models import Count
from django.utils import timezone
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response

from apps.accounts.models import Role, User
from apps.audit.service import record
from apps.common.viewsets import CaseScopedMixin

from .access import assert_can_manage, assert_can_write, cases_for
from .models import Bookmark, Case, CaseMembership, CaseRole, CaseStatus, Finding, Note, Tag, TaggedItem
from .serializers import (BookmarkSerializer, CaseCreateSerializer, CaseSerializer, FindingSerializer, MembershipSerializer,
                          NoteSerializer, TaggedItemSerializer, TagSerializer)

STATUS_FLOW = {
    CaseStatus.OPEN: {CaseStatus.IN_PROGRESS, CaseStatus.CLOSED},
    CaseStatus.IN_PROGRESS: {CaseStatus.REVIEW, CaseStatus.CLOSED},
    CaseStatus.REVIEW: {CaseStatus.IN_PROGRESS, CaseStatus.CLOSED},
    CaseStatus.CLOSED: {CaseStatus.ARCHIVED, CaseStatus.IN_PROGRESS},
    CaseStatus.ARCHIVED: set(),
}


class CaseViewSet(viewsets.ModelViewSet):
    search_fields = ["case_number", "title", "description"]
    filterset_fields = ["status", "is_demo"]
    http_method_names = ["get", "post", "patch", "head", "options"]

    def get_queryset(self):
        return (cases_for(self.request.user).select_related("lead").prefetch_related("memberships__user")
                .annotate(evidence_count=Count("evidence", distinct=True)))

    def get_serializer_class(self):
        return CaseCreateSerializer if self.action == "create" else CaseSerializer

    def create(self, request, *args, **kwargs):
        u = request.user
        if not (u.is_platform_admin or u.role == Role.LEAD):
            raise PermissionDenied("Only lead investigators and administrators can open cases.")
        s = CaseCreateSerializer(data=request.data)
        s.is_valid(raise_exception=True)
        case = s.save(created_by=u, lead=s.validated_data.get("lead") or u)
        CaseMembership.objects.get_or_create(case=case, user=case.lead, defaults={"case_role": CaseRole.LEAD, "added_by": u})
        record(u, "case.create", obj=case, details={"case_number": case.case_number})
        return Response(CaseSerializer(case, context={"request": request}).data, status=status.HTTP_201_CREATED)

    def partial_update(self, request, *args, **kwargs):
        case = self.get_object()
        assert_can_manage(request.user, case)
        allowed = {"title", "description", "classification", "case_type", "source_timezone"}
        bad = set(request.data) - allowed
        if bad:
            raise ValidationError({f: "not editable here" for f in bad})
        s = CaseCreateSerializer(case, data=request.data, partial=True)
        s.is_valid(raise_exception=True)
        s.save()
        record(request.user, "case.update", obj=case, details=request.data)
        return Response(CaseSerializer(case, context={"request": request}).data)

    @action(detail=True, methods=["post"])
    def status(self, request, pk=None):
        case = self.get_object()
        if request.user.role == Role.AUDITOR:
            raise PermissionDenied()
        if not (request.user.is_platform_admin or case.memberships.filter(user=request.user, case_role=CaseRole.LEAD).exists()):
            raise PermissionDenied("Only the case lead or an administrator can change case status.")
        new = request.data.get("status")
        if new not in STATUS_FLOW.get(case.status, set()):
            raise ValidationError({"status": f"cannot move from {case.status} to {new}"})
        old = case.status
        case.status = new
        case.closed_at = timezone.now() if new == CaseStatus.CLOSED else (case.closed_at if new == CaseStatus.ARCHIVED else None)
        case.save()
        record(request.user, "case.status", obj=case, details={"from": old, "to": new, "reason": request.data.get("reason", "")})
        return Response(CaseSerializer(case, context={"request": request}).data)

    @action(detail=True, methods=["get", "post", "delete"])
    def members(self, request, pk=None):
        case = self.get_object()
        if request.method == "GET":
            return Response(MembershipSerializer(case.memberships.select_related("user"), many=True).data)
        assert_can_manage(request.user, case)
        user = User.objects.filter(pk=request.data.get("user"), is_active=True).first()
        if not user:
            raise ValidationError({"user": "unknown or inactive user"})
        if request.method == "DELETE":
            if user == case.lead:
                raise ValidationError({"user": "the case lead cannot be removed"})
            case.memberships.filter(user=user).delete()
            record(request.user, "case.member_removed", obj=case, details={"user": user.username})
            return Response(status=status.HTTP_204_NO_CONTENT)
        role = request.data.get("case_role", CaseRole.ANALYST)
        if role not in CaseRole.values:
            raise ValidationError({"case_role": "invalid"})
        if user.role == Role.AUDITOR and role != CaseRole.REVIEWER:
            role = CaseRole.REVIEWER
        m, _ = CaseMembership.objects.update_or_create(case=case, user=user, defaults={"case_role": role, "added_by": request.user})
        record(request.user, "case.member_added", obj=case, details={"user": user.username, "role": role})
        return Response(MembershipSerializer(m).data, status=status.HTTP_201_CREATED)


class _CaseObjectViewSet(CaseScopedMixin, viewsets.ModelViewSet):
    audit_name = ""

    def get_queryset(self):
        return self.scoped(self.queryset.all())

    def perform_create(self, serializer):
        case = serializer.validated_data.get("case") or self.case_from_request()
        if case not in cases_for(self.request.user):
            raise PermissionDenied()
        assert_can_write(self.request.user, case)
        obj = serializer.save(**self.create_kwargs())
        record(self.request.user, f"{self.audit_name}.create", obj=obj, case=case)

    def create_kwargs(self):
        return {}

    def perform_update(self, serializer):
        assert_can_write(self.request.user, serializer.instance.case)
        obj = serializer.save()
        record(self.request.user, f"{self.audit_name}.update", obj=obj, case=obj.case)

    def perform_destroy(self, instance):
        assert_can_write(self.request.user, instance.case)
        record(self.request.user, f"{self.audit_name}.delete", obj=instance, case=instance.case,
               details={"repr": str(instance)[:200]})
        instance.delete()


class FindingViewSet(_CaseObjectViewSet):
    queryset = Finding.objects.select_related("author", "reviewer").prefetch_related("references")
    serializer_class = FindingSerializer
    filterset_fields = ["nature", "severity", "status"]
    audit_name = "finding"

    def create_kwargs(self):
        return {"author": self.request.user}

    @action(detail=True, methods=["post"])
    def review(self, request, pk=None):
        f = self.get_object()
        assert_can_manage(request.user, f.case)
        if f.author == request.user:
            raise ValidationError("A finding must be reviewed by someone other than its author.")
        f.status, f.reviewer, f.reviewed_at = "REVIEWED", request.user, timezone.now()
        f.save()
        record(request.user, "finding.reviewed", obj=f, case=f.case)
        return Response(FindingSerializer(f).data)


class NoteViewSet(_CaseObjectViewSet):
    queryset = Note.objects.select_related("author")
    serializer_class = NoteSerializer
    audit_name = "note"

    def create_kwargs(self):
        return {"author": self.request.user}

    def perform_update(self, serializer):
        note = serializer.instance
        if note.author != self.request.user:
            raise PermissionDenied("Notes can only be edited by their author.")
        note.revisions = [*note.revisions, {"body": note.body, "at": note.updated_at.isoformat()}]
        super().perform_update(serializer)


class TagViewSet(_CaseObjectViewSet):
    queryset = Tag.objects.annotate(count=Count("items"))
    serializer_class = TagSerializer
    audit_name = "tag"


class TaggedItemViewSet(CaseScopedMixin, mixins.CreateModelMixin, mixins.DestroyModelMixin, mixins.ListModelMixin,
                        viewsets.GenericViewSet):
    queryset = TaggedItem.objects.select_related("tag")
    serializer_class = TaggedItemSerializer
    case_lookup = "tag__case"
    filterset_fields = ["tag", "object_id"]

    def get_queryset(self):
        return self.scoped(self.queryset.all())

    def perform_create(self, serializer):
        tag = serializer.validated_data["tag"]
        if tag.case not in cases_for(self.request.user):
            raise PermissionDenied()
        assert_can_write(self.request.user, tag.case)
        obj = serializer.save(tagged_by=self.request.user)
        record(self.request.user, "tag.apply", obj=obj, case=tag.case, details={"tag": tag.name, "target": obj.object_id})

    def perform_destroy(self, instance):
        assert_can_write(self.request.user, instance.tag.case)
        record(self.request.user, "tag.remove", case=instance.tag.case, details={"tag": instance.tag.name, "target": instance.object_id})
        instance.delete()


class BookmarkViewSet(_CaseObjectViewSet):
    queryset = Bookmark.objects.all()
    serializer_class = BookmarkSerializer
    audit_name = "bookmark"

    def get_queryset(self):
        return super().get_queryset().filter(user=self.request.user)

    def create_kwargs(self):
        return {"user": self.request.user}
