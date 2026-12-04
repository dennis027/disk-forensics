"""Assemble the report context from the database. Everything in the report is
drawn from recorded data; analyst text is clearly attributed."""

from collections import Counter, defaultdict

from django.utils import timezone

from apps.analysis.models import (Artifact, ArtifactSource, FsEntry, ProcessingJob, RecoveredItem, SuspiciousResult,
                                  TimelineEvent, Volume)
from apps.audit.service import verify_chain
from apps.cases.models import Finding, FindingNature, Note
from apps.common import refs
from apps.evidence import custody
from apps.evidence.models import EvidenceItem

NATURE_ORDER = [FindingNature.OBSERVED_FACT, FindingNature.AUTOMATED_DETECTION, FindingNature.ANALYST_INTERPRETATION]
STANDARD_LIMITATIONS = [
    "Analysis was performed on forensic images; conclusions are limited to data present in those images.",
    "File-system timestamps can be modified by users and software. Where $STANDARD_INFORMATION and $FILE_NAME "
    "times disagree this is reported as an anomaly rather than resolved.",
    "Deleted-file recovery depends on whether clusters were reallocated. FAT recovery assumes contiguous "
    "allocation; ext3/ext4 deletion clears block pointers, so only metadata is recoverable without carving.",
    "Carved files have no file-system metadata (name, timestamps, owner). Fragmented files may be incomplete.",
    "Registry key last-write times record the last change to a key, not necessarily the event of interest.",
    "Automated suspicious-file results are static heuristics. No file was executed. A heuristic match is not "
    "proof of malicious intent.",
    "Absence of an artifact is not proof that an activity did not occur; logs and caches may have rolled over or "
    "been cleared.",
]


def build_context(case, options: dict, user) -> dict:
    evidence = list(EvidenceItem.objects.filter(case=case).order_by("evidence_number"))
    ev_rows = []
    any_synthetic = False
    for ev in evidence:
        any_synthetic |= ev.is_synthetic
        ev_rows.append({
            "ev": ev,
            "hashes": list(ev.hashes.order_by("created_at")),
            "custody": list(ev.custody.order_by("seq")),
            "custody_chain": custody.verify(ev),
            "volumes": list(Volume.objects.filter(evidence=ev).order_by("index")),
        })
    findings = list(Finding.objects.filter(case=case, include_in_report=True).prefetch_related("references").order_by("created_at"))
    by_nature = defaultdict(list)
    for f in findings:
        f.ref_list = [refs.describe(r.target) | {"note": r.note} for r in f.references.all()]
        by_nature[f.nature].append(f)
    recovered = list(RecoveredItem.objects.filter(case=case).select_related("evidence").order_by("method", "-confidence")[:300])
    suspicious = list(SuspiciousResult.objects.filter(case=case).exclude(assessment="NO_INDICATORS").order_by("-score")[:50])
    art_counts = Counter(Artifact.objects.filter(case=case).values_list("artifact_type", flat=True))
    sources = list(ArtifactSource.objects.filter(case=case).order_by("status", "path"))
    key_types = ["USB_DEVICE", "WEB_DOWNLOAD", "AUTORUN", "SCHEDULED_TASK", "SERVICE", "RECYCLE_BIN", "PREFETCH",
                 "USERASSIST", "LNK", "EVENT_LOG", "WEB_SEARCH", "USER_ACCOUNT", "SYSTEM_INFO", "OS_INFO"]
    key_artifacts = {t: list(Artifact.objects.filter(case=case, artifact_type=t).order_by("primary_ts")[:40]) for t in key_types}
    start, end = options.get("timeline_start"), options.get("timeline_end")
    tl = TimelineEvent.objects.filter(case=case).exclude(source_type="FILESYSTEM", category="FILE")
    if start:
        tl = tl.filter(ts__gte=start)
    if end:
        tl = tl.filter(ts__lte=end)
    timeline = list(tl.select_related("evidence").order_by("ts")[:400])
    jobs = ProcessingJob.objects.filter(case=case).exclude(tool_versions={}).order_by("-created_at")
    tool_versions = jobs.first().tool_versions if jobs.exists() else {}
    warnings = []
    for j in ProcessingJob.objects.filter(case=case, parent__isnull=True, job_type="FULL_ANALYSIS"):
        warnings += j.warnings
    limitations = list(STANDARD_LIMITATIONS)
    for row in ev_rows:
        for v in row["volumes"]:
            if v.analysis_status in ("UNSUPPORTED", "PARTIAL", "ERROR") and v.allocated:
                limitations.append(f"{row['ev'].evidence_number} volume {v.index}: {v.status_reason}")
    for s in sources:
        if s.status == "FAILED":
            limitations.append(f"Artifact source {s.path} could not be parsed ({'; '.join(s.messages)[:200]}).")
    if any_synthetic:
        limitations.insert(0, "SYNTHETIC EVIDENCE: one or more evidence items were generated for demonstration. "
                              "Findings describe a fictional scenario.")
    notes = list(Note.objects.filter(case=case).select_related("author").order_by("created_at")) if options.get("include_notes", True) else []
    return {
        "case": case, "generated_at": timezone.now(), "generated_by": user, "options": options,
        "evidence_rows": ev_rows, "any_synthetic": any_synthetic,
        "findings_by_nature": [(n, FindingNature(n).label, by_nature.get(n, [])) for n in NATURE_ORDER],
        "finding_count": len(findings),
        "recovered": recovered, "recovered_counts": sorted(Counter(r.method for r in recovered).items()),
        "suspicious": suspicious, "artifact_counts": sorted(art_counts.items()), "artifact_sources": sources,
        "key_artifacts": [(t, key_artifacts[t]) for t in key_types if key_artifacts[t]],
        "timeline": timeline, "tool_versions": tool_versions, "warnings": warnings, "limitations": limitations,
        "notes": notes, "audit": verify_chain(),
        "file_stats": {
            "files": FsEntry.objects.filter(case=case, entry_type="FILE").count(),
            "deleted": FsEntry.objects.filter(case=case, entry_type="FILE", deleted=True).count(),
            "anomalies": FsEntry.objects.filter(case=case).exclude(anomalies=[]).count(),
            "mismatch": FsEntry.objects.filter(case=case, ext_mismatch=True).count(),
        },
        "conclusions": options.get("conclusions", ""),
        "methodology": options.get("methodology", ""),
    }
