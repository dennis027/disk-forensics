"""Idempotent first-run setup: create the initial Super Administrator from the
environment and install the built-in YARA rules."""

import os

from django.core.management.base import BaseCommand

from apps.accounts.models import Role, User


class Command(BaseCommand):
    help = "Create initial admin (DFIR_ADMIN_USERNAME / DFIR_ADMIN_PASSWORD) and built-in rules"

    def handle(self, *args, **opts):
        from apps.analysis.tasks import load_builtin_yara

        username = os.environ.get("DFIR_ADMIN_USERNAME")
        password = os.environ.get("DFIR_ADMIN_PASSWORD")
        if username and password and not User.objects.filter(username=username).exists():
            User.objects.create_superuser(username=username, password=password, email="", role=Role.SUPER_ADMIN,
                                          full_name="Platform Administrator")
            self.stdout.write(f"created super administrator '{username}'")
        load_builtin_yara()
        from apps.accounts.demo import ensure_demo_account

        msg = ensure_demo_account()
        if msg:
            self.stdout.write(msg)
        self.stdout.write("bootstrap complete")
