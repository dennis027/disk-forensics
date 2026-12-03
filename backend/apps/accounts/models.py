from django.contrib.auth.models import AbstractUser
from django.db import models


class Role(models.TextChoices):
    SUPER_ADMIN = "SUPER_ADMIN", "Super Administrator"
    FORENSIC_ADMIN = "FORENSIC_ADMIN", "Forensic Administrator"
    LEAD = "LEAD", "Lead Investigator"
    ANALYST = "ANALYST", "Forensic Analyst"
    AUDITOR = "AUDITOR", "Auditor"


ADMIN_ROLES = {Role.SUPER_ADMIN, Role.FORENSIC_ADMIN}


class User(AbstractUser):
    full_name = models.CharField(max_length=200, blank=True)
    role = models.CharField(max_length=20, choices=Role.choices, default=Role.ANALYST)
    badge_number = models.CharField(max_length=50, blank=True, help_text="Investigator identifier printed on reports")
    organization = models.CharField(max_length=200, blank=True)
    display_timezone = models.CharField(max_length=64, default="UTC")

    @property
    def is_platform_admin(self) -> bool:
        return self.role in ADMIN_ROLES or self.is_superuser

    @property
    def is_auditor(self) -> bool:
        return self.role == Role.AUDITOR

    def __str__(self):
        return self.full_name or self.username
