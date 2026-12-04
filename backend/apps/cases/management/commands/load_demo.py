"""Load training case DFIR-2026-001 from the synthetic evidence in DEMO_ROOT.

This registers the two synthetic E01 images and queues them through the normal
pipeline (ingest → hash verification → full analysis), exactly as a real
submission would go. Nothing is pre-computed: every volume, file, artifact and
timeline entry the case shows comes from the platform analysing the images.

Optional demo accounts (--users) are for local training only and are printed once.
"""

import json
import secrets

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils.dateparse import parse_datetime

from apps.accounts.models import Role, User
from apps.analysis.runtime import JobRunner
from apps.audit.service import record
from apps.cases.models import Case, CaseMembership, CaseRole, Note
from apps.evidence import custody
from apps.evidence.models import CustodyAction, EvidenceItem, EvidenceKind

DEMO_USERS = [("demo.lead", Role.LEAD, CaseRole.LEAD, "Demo Lead Investigator"),
              ("demo.analyst", Role.ANALYST, CaseRole.ANALYST, "Demo Forensic Analyst"),
              ("demo.auditor", Role.AUDITOR, CaseRole.REVIEWER, "Demo Auditor")]

BRIEFING = """TRAINING CASE. ALL EVIDENCE IS SYNTHETIC.

Background (fictional): Halvorsen Dynamics' security team was told that confidential
"Project Aurora" files may have left the company on a USB stick shortly before an
employee resigned. The workstation HD-WS-0142 was imaged, and a USB stick labelled
TRANSFER was handed in.

Questions for the examiner:
1. Was a USB mass-storage device connected to HD-WS-0142? When, and which device?
2. Were Project Aurora files copied to it? What links the stick to the workstation?
3. Was any unusual software downloaded or run? Does it persist? Was it disguised?
4. Was there any attempt to delete or hide activity?

Keep observed facts, automated detections and your own interpretations separate.
This note was written by the demo loader. It is a briefing, not a finding."""


class Command(BaseCommand):
    help = "Register and analyse the synthetic DFIR-2026-001 training case"

    def add_arguments(self, parser):
        parser.add_argument("--users", action="store_true", help="also create demo.lead / demo.analyst / demo.auditor")
        parser.add_argument("--owner", help="username that will lead the case (default: demo.lead or first super admin)")
        parser.add_argument("--no-analyze", action="store_true", help="ingest only")

    def handle(self, *args, **opts):
        sc_path = settings.DEMO_ROOT / "scenario.json"
        if not sc_path.exists():
            raise CommandError(f"{sc_path} not found: build the demo evidence first (make demo-build)")
        sc = json.loads(sc_path.read_text())
        if not sc.get("synthetic"):
            raise CommandError("scenario.json is not marked synthetic; refusing to load it as a demo")
        meta = sc["case"]
        if Case.objects.filter(case_number=meta["case_number"]).exists():
            raise CommandError(f"case {meta['case_number']} already exists")

        created = []
        if opts["users"]:
            for username, role, _, name in DEMO_USERS:
                if not User.objects.filter(username=username).exists():
                    pw = secrets.token_urlsafe(12)
                    User.objects.create_user(username=username, password=pw, role=role, full_name=name,
                                             organization="Demo (synthetic)")
                    created.append((username, pw))
        owner = (User.objects.filter(username=opts["owner"]).first() if opts["owner"] else None) \
            or User.objects.filter(username="demo.lead").first() \
            or User.objects.filter(role=Role.SUPER_ADMIN).order_by("date_joined").first()
        if owner is None:
            raise CommandError("no user to own the case: run `manage.py bootstrap` or pass --users")

        with transaction.atomic():
            case = Case.objects.create(case_number=meta["case_number"], title=meta["title"], description=meta["description"],
                                       classification=meta.get("classification", "TRAINING"), case_type="Data exfiltration (training)",
                                       source_timezone=meta["source_timezone"], is_demo=True, lead=owner, created_by=owner)
            CaseMembership.objects.create(case=case, user=owner, case_role=CaseRole.LEAD, added_by=owner)
            for username, _, case_role, _ in DEMO_USERS:
                u = User.objects.filter(username=username).first()
                if u and u != owner:
                    CaseMembership.objects.get_or_create(case=case, user=u, defaults={"case_role": case_role, "added_by": owner})
            Note.objects.create(case=case, author=owner, body=BRIEFING)
            record(owner, "case.create", obj=case, details={"case_number": case.case_number, "demo": True})

            jobs = []
            for e in sc["evidence"]:
                missing = [f for f in e["files"] if not (settings.DEMO_ROOT / "evidence" / f).is_file()]
                if missing:
                    raise CommandError(f"missing demo evidence files: {missing}")
                ev = EvidenceItem.objects.create(
                    case=case, evidence_number=e["evidence_number"], label=e["label"],
                    kind=EvidenceKind.REMOVABLE_IMAGE if e["kind"] == "REMOVABLE" else EvidenceKind.DISK_IMAGE,
                    description="SYNTHETIC training evidence. " + sc["notice"],
                    source_make=e["source_make"], source_model=e["source_model"], source_serial=e["source_serial"],
                    acquired_by=e["acquired_by"], acquisition_tool=e["acquisition_tool"],
                    acquisition_method=e["acquisition_method"], acquired_at=parse_datetime("2026-03-12T09:00:00Z"),
                    declared_sha256=e["media_sha256"], is_synthetic=True, registered_by=owner)
                custody.add_event(ev, CustodyAction.REGISTERED, owner, to_party=str(owner),
                                  purpose=f"Registered in case {case.case_number}",
                                  notes="Synthetic demo evidence loaded by `manage.py load_demo`")
                runner = JobRunner.create(case, ev, "INGEST", owner, params={"source_kind": "demo"})
                record(owner, "evidence.register", obj=ev, details={"number": ev.evidence_number, "source": "demo"})
                source = {"kind": "demo", "paths": [f"evidence/{f}" for f in e["files"]],
                          "then_analyze": not opts["no_analyze"]}
                jobs.append((ev, source, runner))

            def dispatch():
                from apps.evidence.tasks import ingest_evidence

                for ev, source, runner in jobs:
                    ingest_evidence.apply_async(args=[str(ev.id), source, str(runner.job.id), owner.id], queue="ingest")

            transaction.on_commit(dispatch)

        self.stdout.write(self.style.SUCCESS(f"Loaded {case.case_number} ({len(jobs)} evidence items queued for ingest + analysis)"))
        for username, pw in created:
            self.stdout.write(f"  demo account {username} / {pw}   (shown once; local training use only)")
