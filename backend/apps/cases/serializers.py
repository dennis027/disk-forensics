from rest_framework import serializers

from apps.common import refs

from .access import can_manage, can_write, case_role
from .models import Bookmark, Case, CaseMembership, Finding, FindingReference, Note, Tag, TaggedItem


class MembershipSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source="user.username", read_only=True)
    full_name = serializers.CharField(source="user.full_name", read_only=True)

    class Meta:
        model = CaseMembership
        fields = ["id", "user", "username", "full_name", "case_role", "added_at"]


class CaseSerializer(serializers.ModelSerializer):
    lead_name = serializers.CharField(source="lead.__str__", read_only=True)
    members = MembershipSerializer(source="memberships", many=True, read_only=True)
    my_access = serializers.SerializerMethodField()
    evidence_count = serializers.IntegerField(read_only=True, default=0)

    class Meta:
        model = Case
        fields = ["id", "case_number", "title", "description", "status", "classification", "case_type", "lead",
                  "lead_name", "opened_at", "closed_at", "source_timezone", "is_demo", "members", "my_access",
                  "evidence_count", "created_at"]
        read_only_fields = ["opened_at", "closed_at", "is_demo", "created_at"]

    def get_my_access(self, case):
        u = self.context["request"].user
        return {"role": case_role(u, case), "can_write": can_write(u, case), "can_manage": can_manage(u, case)}


class CaseCreateSerializer(serializers.ModelSerializer):
    class Meta:
        model = Case
        fields = ["id", "case_number", "title", "description", "classification", "case_type", "lead", "source_timezone"]
        # Optional: the view makes the creating user the lead when none is given.
        extra_kwargs = {"lead": {"required": False}}

    def validate_source_timezone(self, v):
        from zoneinfo import available_timezones

        if v not in available_timezones() and v != "UTC":
            raise serializers.ValidationError("unknown IANA timezone")
        return v


class RefField(serializers.Serializer):
    type = serializers.CharField()
    id = serializers.CharField()


def describe_generic(obj):
    try:
        return refs.describe(obj.target)
    except Exception:
        return {"type": None, "label": "(unavailable)"}


class FindingReferenceSerializer(serializers.ModelSerializer):
    target = serializers.SerializerMethodField()

    class Meta:
        model = FindingReference
        fields = ["id", "target", "note"]

    def get_target(self, obj):
        return describe_generic(obj)


class FindingSerializer(serializers.ModelSerializer):
    references = FindingReferenceSerializer(many=True, read_only=True)
    add_references = serializers.ListField(child=serializers.DictField(), write_only=True, required=False)
    author_name = serializers.CharField(source="author.__str__", read_only=True)
    reviewer_name = serializers.CharField(source="reviewer.__str__", read_only=True, default=None)

    class Meta:
        model = Finding
        fields = ["id", "case", "title", "nature", "severity", "category", "narrative", "status", "author", "author_name",
                  "reviewer", "reviewer_name", "reviewed_at", "include_in_report", "created_at", "updated_at",
                  "references", "add_references"]
        read_only_fields = ["author", "reviewer", "reviewed_at", "status"]

    def validate(self, attrs):
        nature = attrs.get("nature", getattr(self.instance, "nature", None))
        new_refs = attrs.get("add_references") or []
        existing = self.instance.references.count() if self.instance else 0
        if nature in ("OBSERVED_FACT", "AUTOMATED_DETECTION") and not (new_refs or existing):
            raise serializers.ValidationError(
                {"add_references": "Observed facts and automated detections must cite at least one evidence source."})
        case = attrs.get("case", getattr(self.instance, "case", None))
        attrs["_resolved"] = [(refs.resolve(case, r.get("type"), r.get("id")), r.get("note", "")) for r in new_refs]
        return attrs

    def _save_refs(self, finding, resolved):
        from django.contrib.contenttypes.models import ContentType

        for obj, note in resolved:
            FindingReference.objects.get_or_create(finding=finding, content_type=ContentType.objects.get_for_model(obj),
                                                   object_id=str(obj.pk), defaults={"note": note[:500]})

    def create(self, validated):
        resolved = validated.pop("_resolved", [])
        validated.pop("add_references", None)
        f = super().create(validated)
        self._save_refs(f, resolved)
        return f

    def update(self, instance, validated):
        resolved = validated.pop("_resolved", [])
        validated.pop("add_references", None)
        f = super().update(instance, validated)
        self._save_refs(f, resolved)
        return f


class NoteSerializer(serializers.ModelSerializer):
    author_name = serializers.CharField(source="author.__str__", read_only=True)
    ref = RefField(write_only=True, required=False)
    target = serializers.SerializerMethodField()

    class Meta:
        model = Note
        fields = ["id", "case", "author", "author_name", "body", "ref", "target", "created_at", "updated_at", "revisions"]
        read_only_fields = ["author", "revisions"]

    def get_target(self, obj):
        return describe_generic(obj) if obj.content_type_id else None

    def validate(self, attrs):
        ref = attrs.pop("ref", None)
        if ref:
            obj = refs.resolve(attrs.get("case") or self.instance.case, ref["type"], ref["id"])
            from django.contrib.contenttypes.models import ContentType

            attrs["content_type"] = ContentType.objects.get_for_model(obj)
            attrs["object_id"] = str(obj.pk)
        return attrs


class TagSerializer(serializers.ModelSerializer):
    count = serializers.IntegerField(read_only=True, default=0)

    class Meta:
        model = Tag
        fields = ["id", "case", "name", "color", "count"]


class TaggedItemSerializer(serializers.ModelSerializer):
    ref = RefField(write_only=True)
    target = serializers.SerializerMethodField()
    tag_name = serializers.CharField(source="tag.name", read_only=True)
    tag_color = serializers.CharField(source="tag.color", read_only=True)

    class Meta:
        model = TaggedItem
        fields = ["id", "tag", "tag_name", "tag_color", "ref", "target", "tagged_by", "tagged_at"]
        read_only_fields = ["tagged_by"]

    def get_target(self, obj):
        return describe_generic(obj)

    def validate(self, attrs):
        from django.contrib.contenttypes.models import ContentType

        ref = attrs.pop("ref")
        obj = refs.resolve(attrs["tag"].case, ref["type"], ref["id"])
        attrs["content_type"] = ContentType.objects.get_for_model(obj)
        attrs["object_id"] = str(obj.pk)
        return attrs


class BookmarkSerializer(serializers.ModelSerializer):
    ref = RefField(write_only=True)
    target = serializers.SerializerMethodField()

    class Meta:
        model = Bookmark
        fields = ["id", "case", "label", "ref", "target", "created_at"]

    def get_target(self, obj):
        return describe_generic(obj)

    def validate(self, attrs):
        from django.contrib.contenttypes.models import ContentType

        ref = attrs.pop("ref")
        obj = refs.resolve(attrs["case"], ref["type"], ref["id"])
        attrs["content_type"] = ContentType.objects.get_for_model(obj)
        attrs["object_id"] = str(obj.pk)
        return attrs
