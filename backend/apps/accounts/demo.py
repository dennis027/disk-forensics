"""The shared public demo account (hosted demo only).

Set DFIR_DEMO_USERNAME and DFIR_DEMO_PASSWORD to enable it. The account is a Forensic
Analyst and a member of the demo case(s) only. It cannot open cases, register evidence or
manage users, and its profile cannot be edited, because everyone shares it. The password
is re-applied from the environment at every boot, so changing the variable rotates it.
"""

from django.conf import settings

from .models import Role, User


def is_demo_account(user) -> bool:
    return bool(settings.DEMO_USERNAME) and getattr(user, "username", None) == settings.DEMO_USERNAME


def ensure_demo_account() -> str | None:
    from apps.cases.models import Case, CaseMembership, CaseRole

    username, password = settings.DEMO_USERNAME, settings.DEMO_PASSWORD
    if not (username and password):
        return None
    user, created = User.objects.get_or_create(
        username=username,
        defaults={"role": Role.ANALYST, "full_name": "Demo visitor", "organization": "Public demo"})
    changed = created
    if user.role != Role.ANALYST or user.is_superuser or user.is_staff or not user.is_active:
        user.role, user.is_superuser, user.is_staff, user.is_active = Role.ANALYST, False, False, True
        changed = True
    if not user.check_password(password):
        user.set_password(password)
        changed = True
    if changed:
        user.save()
    for case in Case.objects.filter(is_demo=True):
        owner = case.lead
        CaseMembership.objects.get_or_create(case=case, user=user,
                                             defaults={"case_role": CaseRole.ANALYST, "added_by": owner})
    return f"{'created' if created else 'checked'} demo account '{username}'"
