from rest_framework import serializers

from .models import CustodyEvent, EvidenceItem, EvidenceSegment, HashRecord


class SegmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = EvidenceSegment
        fields = ["index", "filename", "size", "sha256"]


class HashRecordSerializer(serializers.ModelSerializer):
    computed_by_name = serializers.CharField(source="computed_by.__str__", default=None, read_only=True)

    class Meta:
        model = HashRecord
        fields = ["id", "phase", "scope", "md5", "sha1", "sha256", "bytes_hashed", "duration_seconds", "computed_by_name",
                  "reference", "matches_reference", "tool", "created_at", "job"]


class CustodySerializer(serializers.ModelSerializer):
    recorded_by_name = serializers.CharField(source="recorded_by.__str__", default=None, read_only=True)

    class Meta:
        model = CustodyEvent
        fields = ["id", "seq", "action", "occurred_at", "from_party", "to_party", "location", "purpose", "notes",
                  "recorded_by_name", "recorded_at", "prev_hash", "entry_hash"]
        read_only_fields = ["seq", "recorded_at", "prev_hash", "entry_hash"]


class EvidenceSerializer(serializers.ModelSerializer):
    segments = SegmentSerializer(many=True, read_only=True)
    registered_by_name = serializers.CharField(source="registered_by.__str__", read_only=True)
    latest_media_sha256 = serializers.SerializerMethodField()

    class Meta:
        model = EvidenceItem
        fields = ["id", "case", "evidence_number", "label", "kind", "fmt", "description", "original_filename",
                  "container_size", "media_size", "sector_size", "source_make", "source_model", "source_serial",
                  "acquired_by", "acquired_at", "acquisition_tool", "acquisition_method", "acquisition_notes",
                  "declared_md5", "declared_sha1", "declared_sha256", "container_metadata", "is_synthetic",
                  "integrity_status", "analysis_status", "registered_by_name", "created_at", "segments",
                  "latest_media_sha256"]
        read_only_fields = ["fmt", "original_filename", "container_size", "media_size", "sector_size", "container_metadata",
                            "integrity_status", "analysis_status", "created_at", "is_synthetic"]
        # Optional: the view assigns <case number>-E<nnn> when none is given.
        extra_kwargs = {"evidence_number": {"required": False}}

    def get_latest_media_sha256(self, ev):
        h = ev.hashes.filter(scope="MEDIA").order_by("-created_at").first()
        return h.sha256 if h else None

    def validate_declared_md5(self, v):
        return _hex(v, 32)

    def validate_declared_sha1(self, v):
        return _hex(v, 40)

    def validate_declared_sha256(self, v):
        return _hex(v, 64)


def _hex(v, n):
    v = (v or "").strip().lower()
    if v and (len(v) != n or any(c not in "0123456789abcdef" for c in v)):
        raise serializers.ValidationError(f"expected {n} hex characters")
    return v
