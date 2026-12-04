"""End-to-end: register → ingest → full analysis → API → report, on a ground-truth fixture.

Every assertion is checked against engine/tests/fixtures/manifest.json, which was
written by the image builder that planted the data — not against our own output.
"""

import base64
import os

import pytest

from apps.analysis.models import (Artifact, FsEntry, ProcessingJob, RecoveredItem, SuspiciousResult, TimelineEvent,
                                  Volume)
from apps.evidence.models import EvidenceItem, HashRecord

pytestmark = pytest.mark.django_db(transaction=False)


@pytest.fixture
def analysed(case, lead_client, import_fixture, django_capture_on_commit_callbacks):
    import_fixture("mixed_mbr.E01")
    with django_capture_on_commit_callbacks(execute=True):
        r = lead_client.post("/api/evidence/", {"case": str(case.id), "label": "Fixture disk",
                                                "import_paths": ["mixed_mbr.E01"], "analyze": "true"}, format="json")
    assert r.status_code == 201, r.content
    return EvidenceItem.objects.get(pk=r.data["id"])


def test_ingest_hashes_and_integrity(analysed, manifest):
    ev = analysed
    m = manifest["images"]["mixed_mbr"]
    failed = ProcessingJob.objects.filter(evidence=ev, status="FAILED").values_list("job_type", "error")
    assert not list(failed), list(failed)
    assert ev.integrity_status == "VERIFIED"
    assert ev.fmt == "E01" and ev.media_size == m["size"]
    media = HashRecord.objects.filter(evidence=ev, scope="MEDIA")
    assert {h.sha256 for h in media} == {m["sha256"]}
    phases = set(media.values_list("phase", flat=True))
    assert {"INGEST", "PRE_ANALYSIS", "POST_ANALYSIS"} <= phases
    # The E01's own embedded MD5 was compared and matched
    assert media.filter(matches_reference=True).exists()
    # evidence files in the store are read-only
    for p in ev.segment_paths():
        assert oct(os.stat(p).st_mode & 0o777) == "0o444"


def test_volumes_and_filesystems(analysed, manifest):
    parts = manifest["images"]["mixed_mbr"]["partitions"]
    vols = {v.start_sector: v for v in Volume.objects.filter(evidence=analysed) if v.fs_type}
    for p in parts:
        v = vols[p["start_sector"]]
        assert v.fs_type == p["fs_type"]
        if p.get("label"):
            assert v.fs_label == p["label"]
    files = manifest["images"]["mixed_mbr"]["files"]["ntfs"]
    ntfs = vols[parts[1]["start_sector"]]
    assert ntfs.fs_serial.replace("-", "").upper().endswith(files["volume_serial"][-8:])
    rep = FsEntry.objects.get(volume=ntfs, path="/Users/alice/Documents/report.txt")
    assert rep.sha256 == files["/Users/alice/Documents/report.txt"]
    assert any(s.get("name") == "secret" for s in rep.streams)
    assert FsEntry.objects.get(volume=ntfs, path="/Users/alice/Documents/hidden.txt").hidden
    deleted = FsEntry.objects.get(volume=ntfs, path="/Users/alice/Documents/removed.pdf")
    assert deleted.deleted
    stomped = FsEntry.objects.get(volume=ntfs, path="/Users/alice/Documents/stomped.exe")
    assert "SI_CREATED_BEFORE_FN_CREATED" in stomped.anomalies


def test_recovery_and_carving(analysed, manifest):
    files = manifest["images"]["mixed_mbr"]["files"]
    rec = RecoveredItem.objects.filter(evidence=analysed)
    shas = set(rec.values_list("sha256", flat=True))
    assert files["ntfs"]["deleted:/Users/alice/Documents/removed.pdf"] in shas
    assert files["fat"]["deleted:/docs/gone.pdf"] in shas
    carved = {(r.image_offset, r.sha256) for r in rec.filter(method="CARVED")}
    for key in ("carve:png",):
        exp = files["fat"][key]
        assert (exp["offset"], exp["sha256"]) in carved
    exp = files["ntfs"]["carve:jpeg"]
    assert (exp["offset"], exp["sha256"]) in carved


def test_suspicious_timeline_and_api(analysed, lead_client, case):
    s = SuspiciousResult.objects.filter(evidence=analysed, path__endswith="stomped.exe").first()
    assert s is not None and s.assessment in ("LOW_SUSPICION", "SUSPICIOUS")
    assert TimelineEvent.objects.filter(evidence=analysed).count() > 10
    # every timeline event keeps its original value + source format
    assert not TimelineEvent.objects.filter(evidence=analysed, ts_source_format="").exists()

    r = lead_client.get(f"/api/evidence/{analysed.id}/bytes/", {"offset": 0, "length": 512})
    assert r.status_code == 200
    mbr = base64.b64decode(r.data["data_b64"])
    assert mbr[510:512] == b"\x55\xaa"
    assert lead_client.get(f"/api/evidence/{analysed.id}/bytes/", {"offset": 0, "length": 10**9}).data["length"] <= 65536

    r = lead_client.get("/api/dashboard/", {"case": str(case.id)})
    assert r.status_code == 200
    r = lead_client.get(f"/api/evidence/{analysed.id}/custody/")
    assert r.data["chain"]["valid"] is True
    actions = [e["action"] for e in r.data["events"]]
    assert actions[0] == "REGISTERED" and "INGESTED" in actions and "ANALYSED" in actions


def test_search_and_report(analysed, lead_client, case, django_capture_on_commit_callbacks):
    with django_capture_on_commit_callbacks(execute=True):
        r = lead_client.post("/api/searches/", {"case": str(case.id), "evidence": str(analysed.id), "query": "alice",
                                                "mode": "TEXT"}, format="json")
    assert r.status_code in (201, 202), r.content
    sid = r.data["id"]
    hits = lead_client.get(f"/api/searches/{sid}/hits/").data
    hits = hits["results"] if isinstance(hits, dict) else hits
    assert len(hits) > 0 and all(h["region"] for h in hits)

    with django_capture_on_commit_callbacks(execute=True):
        r = lead_client.post("/api/reports/", {"case": str(case.id), "title": "Test report", "fmt": "HTML"}, format="json")
    assert r.status_code == 201, r.content
    r = lead_client.get(f"/api/reports/{r.data['id']}/download/")
    assert r.status_code == 200, getattr(r, "data", r)
    html = b"".join(r.streaming_content).decode()
    assert "T-2026-001" in html
    assert analysed.evidence_number in html
    assert r["X-Report-SHA256"]


# ----------------------------------------------------------------- demo case (synthetic DFIR-2026-001)
DEMO = __import__("pathlib").Path("/app/demo/scenario.json")


@pytest.mark.skipif(not DEMO.exists(), reason="demo evidence not built")
def test_demo_case_rediscovers_ground_truth(users, settings, django_capture_on_commit_callbacks):
    """Load the demo through the normal pipeline; the analysis must rediscover what the builder planted."""
    import json

    from django.core.management import call_command

    from apps.analysis.models import Artifact
    from apps.cases.models import Case

    gt = json.loads(DEMO.read_text())["ground_truth"]
    with django_capture_on_commit_callbacks(execute=True):
        call_command("load_demo", "--owner", users["SUPER_ADMIN"].username)
    case = Case.objects.get(case_number="DFIR-2026-001")
    assert case.is_demo
    evs = list(EvidenceItem.objects.filter(case=case))
    assert len(evs) == 2 and all(e.is_synthetic and e.integrity_status == "VERIFIED" for e in evs), \
        [(e.evidence_number, e.integrity_status, e.analysis_status) for e in evs]

    arts = Artifact.objects.filter(case=case)
    usb = arts.filter(artifact_type="USB_DEVICE").first()
    assert usb and usb.data["serial"].startswith(gt["usb"]["serial"])
    assert usb.data["last_removal"] == gt["usb"]["last_removal"]
    lnk_targets = {a.data.get("target_path") or a.data.get("local_path") for a in arts.filter(artifact_type="LNK")}
    assert set(gt["lnk_to_usb"]) <= lnk_targets, lnk_targets
    assert arts.filter(artifact_type="AUTORUN", data__name="SyncHelper").exists()
    assert arts.filter(artifact_type="WEB_DOWNLOAD").exists()

    exe = gt["suspicious_exe"]
    stomped = FsEntry.objects.get(evidence__case=case, path=exe["timestomped_path"])
    assert stomped.sha256 == exe["sha256"]
    assert "SI_CREATED_BEFORE_FN_CREATED" in stomped.anomalies
    assert SuspiciousResult.objects.filter(case=case, sha256=exe["sha256"]).exists()

    rec_shas = set(RecoveredItem.objects.filter(evidence__case=case).values_list("sha256", flat=True))
    assert gt["deleted_laptop"]["sha256"] in rec_shas
    for c in gt["carvable_laptop"] + gt["carvable_usb"]:
        assert RecoveredItem.objects.filter(evidence__case=case, method="CARVED", image_offset=c["offset"],
                                            sha256=c["sha256"]).exists(), c

    # Identical files on laptop and USB → cross-evidence hash correlation
    for name, sha in gt["shared_files_laptop_and_usb"].items():
        assert FsEntry.objects.filter(evidence__case=case, sha256=sha).values("evidence").distinct().count() == 2, name
