from rest_framework import serializers

from .models import (Artifact, ArtifactSource, FsEntry, ProcessingJob, RecoveredItem, SearchHit, SearchJob, SuspiciousResult,
                     TimelineEvent, Volume, YaraRuleSet)


class VolumeSerializer(serializers.ModelSerializer):
    offset = serializers.IntegerField(read_only=True)

    class Meta:
        model = Volume
        fields = "__all__"


class FsEntryListSerializer(serializers.ModelSerializer):
    class Meta:
        model = FsEntry
        fields = ["id", "volume", "meta_addr", "name", "path", "parent_path", "extension", "entry_type", "size", "allocated",
                  "deleted", "orphan", "hidden", "system", "created", "modified", "accessed", "changed", "signature",
                  "ext_mismatch", "sha256", "recoverability", "anomalies", "local_time", "streams"]


class FsEntryDetailSerializer(serializers.ModelSerializer):
    evidence_number = serializers.CharField(source="evidence.evidence_number", read_only=True)
    volume_label = serializers.CharField(source="volume.__str__", read_only=True)

    class Meta:
        model = FsEntry
        fields = "__all__"


class RecoveredSerializer(serializers.ModelSerializer):
    evidence_number = serializers.CharField(source="evidence.evidence_number", read_only=True)
    volume_index = serializers.IntegerField(source="volume.index", read_only=True, default=None)

    class Meta:
        model = RecoveredItem
        exclude = ["derived_path"]


class ArtifactSourceSerializer(serializers.ModelSerializer):
    class Meta:
        model = ArtifactSource
        fields = "__all__"


class ArtifactSerializer(serializers.ModelSerializer):
    source_path = serializers.CharField(source="source.path", read_only=True)
    parser = serializers.CharField(source="source.parser", read_only=True)
    parser_version = serializers.CharField(source="source.parser_version", read_only=True)
    parse_status = serializers.CharField(source="source.status", read_only=True)
    evidence_number = serializers.CharField(source="evidence.evidence_number", read_only=True)

    class Meta:
        model = Artifact
        fields = ["id", "case", "evidence", "evidence_number", "fs_entry", "artifact_type", "summary", "primary_ts", "user",
                  "data", "locator", "source", "source_path", "parser", "parser_version", "parse_status"]


class TimelineEventSerializer(serializers.ModelSerializer):
    evidence_number = serializers.CharField(source="evidence.evidence_number", read_only=True)
    artifact_type = serializers.CharField(source="artifact.artifact_type", read_only=True, default=None)
    path = serializers.CharField(source="fs_entry.path", read_only=True, default=None)

    class Meta:
        model = TimelineEvent
        fields = ["id", "evidence", "evidence_number", "ts", "ts_original", "ts_source_format", "ts_kind", "category",
                  "description", "source_type", "artifact", "artifact_type", "fs_entry", "path", "user", "confidence",
                  "caveats"]


class SuspiciousSerializer(serializers.ModelSerializer):
    verdict_by_name = serializers.CharField(source="verdict_by.__str__", read_only=True, default=None)
    evidence_number = serializers.CharField(source="evidence.evidence_number", read_only=True)

    class Meta:
        model = SuspiciousResult
        fields = ["id", "case", "evidence", "evidence_number", "fs_entry", "recovered", "path", "sha256", "score",
                  "assessment", "result", "analyst_verdict", "verdict_by_name", "verdict_note", "reputation", "created_at"]


class YaraRuleSetSerializer(serializers.ModelSerializer):
    class Meta:
        model = YaraRuleSet
        fields = ["id", "name", "description", "source", "sha256", "enabled", "version", "builtin", "created_at", "updated_at"]
        read_only_fields = ["sha256", "version", "builtin"]

    def validate_source(self, src):
        import yara

        if len(src) > 512 * 1024:
            raise serializers.ValidationError("rule source too large")
        try:
            yara.compile(source=src)
        except yara.SyntaxError as exc:
            raise serializers.ValidationError(f"YARA syntax error: {exc}")
        if "import \"" in src and any(m in src for m in ('import "cuckoo"', 'import "magic"')):
            raise serializers.ValidationError("module not available in this build")
        return src


class JobSerializer(serializers.ModelSerializer):
    evidence_number = serializers.CharField(source="evidence.evidence_number", read_only=True, default=None)

    class Meta:
        model = ProcessingJob
        fields = ["id", "case", "evidence", "evidence_number", "job_type", "status", "stage", "progress_done", "progress_total",
                  "progress_unit", "params", "result", "warnings", "error", "tool_versions", "created_at", "started_at",
                  "finished_at", "parent"]


class SearchJobSerializer(serializers.ModelSerializer):
    class Meta:
        model = SearchJob
        fields = ["id", "case", "evidence", "query", "mode", "encodings", "status", "hit_count", "truncated", "job",
                  "created_at"]
        read_only_fields = ["status", "hit_count", "truncated", "job"]

    def validate(self, attrs):
        import re

        mode = attrs.get("mode")
        q = attrs.get("query", "")
        if mode not in ("TEXT", "REGEX", "HEX"):
            raise serializers.ValidationError({"mode": "TEXT, REGEX or HEX"})
        if len(q) < 3:
            raise serializers.ValidationError({"query": "at least 3 characters"})
        if mode == "HEX":
            try:
                bytes.fromhex(q.replace(" ", ""))
            except ValueError:
                raise serializers.ValidationError({"query": "invalid hex"})
        if mode == "REGEX":
            try:
                re.compile(q.encode())
            except re.error as exc:
                raise serializers.ValidationError({"query": f"invalid regex: {exc}"})
        if attrs["evidence"].case_id != attrs["case"].id:
            raise serializers.ValidationError({"evidence": "not in this case"})
        return attrs


class SearchHitSerializer(serializers.ModelSerializer):
    path = serializers.CharField(source="fs_entry.path", default=None, read_only=True)

    class Meta:
        model = SearchHit
        fields = ["id", "image_offset", "length", "encoding", "volume", "fs_entry", "path", "region", "preview"]
