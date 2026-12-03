"""Single source of truth for case-level authorisation.

Every case-scoped queryset goes through `cases_for(user)`; every write goes
through `assert_can_write(user, case)`. Non-members receive 404 (not 403) so
case existence is not disclosed.
"""

from django.http import Http404
from rest_framework.exceptions import PermissionDenied

from apps.accounts.models import Role

from .models import READ_ONLY_STATUSES, Case, CaseRole


def cases_for(user):
    if not user.is_authenticated:
        return Case.objects.none()
    if user.is_platform_admin or user.role == Role.AUDITOR:
        return Case.objects.all()
    return Case.objects.filter(memberships__user=user).distinct()


def get_case_or_404(user, case_id) -> Case:
    try:
        return cases_for(user).get(pk=case_id)
    except (Case.DoesNotExist, ValueError, Exception) as exc:
        if isinstance(exc, (Case.DoesNotExist, ValueError)) or exc.__class__.__name__ == "ValidationError":
            raise Http404("Case not found")
        raise


def case_role(user, case):
    m = case.memberships.filter(user=user).first()
    return m.case_role if m else None


def can_write(user, case) -> bool:
    if case.status in READ_ONLY_STATUSES or user.role == Role.AUDITOR:
        return False
    if user.is_platform_admin:
        return True
    return case_role(user, case) in (CaseRole.LEAD, CaseRole.ANALYST)


def can_manage(user, case) -> bool:
    """Membership, status changes, evidence registration."""
    if user.role == Role.AUDITOR:
        return False
    if user.is_platform_admin:
        return True
    return case_role(user, case) == CaseRole.LEAD


def assert_can_write(user, case):
    if not can_write(user, case):
        if case.status in READ_ONLY_STATUSES:
            raise PermissionDenied(f"Case is {case.get_status_display().lower()}: it is read-only.")
        raise PermissionDenied("You have read-only access to this case.")


def assert_can_manage(user, case):
    if not can_manage(user, case):
        raise PermissionDenied("Only the case lead or a forensic administrator can do this.")
