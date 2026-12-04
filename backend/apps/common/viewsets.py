from django.http import Http404
from rest_framework import viewsets

from apps.cases.access import assert_can_write, cases_for, get_case_or_404


class CaseScopedMixin:
    """Restricts every queryset to cases the user may view; `?case=` narrows further.
    `case_lookup` is the ORM path from the model to Case."""

    case_lookup = "case"

    def scoped(self, qs):
        user = self.request.user
        qs = qs.filter(**{f"{self.case_lookup}__in": cases_for(user)})
        case = self.request.query_params.get("case")
        if case:
            try:
                qs = qs.filter(**{f"{self.case_lookup}__id": case})
            except Exception:
                raise Http404
        return qs

    def case_from_request(self, field="case"):
        cid = self.request.data.get(field) or self.request.query_params.get(field)
        if not cid:
            from rest_framework.exceptions import ValidationError

            raise ValidationError({field: "required"})
        return get_case_or_404(self.request.user, cid)

    def check_write(self, case):
        assert_can_write(self.request.user, case)


class CaseScopedReadOnlyViewSet(CaseScopedMixin, viewsets.ReadOnlyModelViewSet):
    def get_queryset(self):
        return self.scoped(super().get_queryset())
