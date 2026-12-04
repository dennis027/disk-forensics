from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularRedocView
from rest_framework.routers import DefaultRouter

from apps.accounts import views as acc
from apps.audit.views import AuditViewSet
from apps.cases import views as cases
from apps.evidence import views as evidence
from apps.reporting.views import ReportViewSet

router = DefaultRouter()
router.register("users", acc.UserViewSet, basename="user")
router.register("audit", AuditViewSet, basename="audit")
router.register("cases", cases.CaseViewSet, basename="case")
router.register("findings", cases.FindingViewSet, basename="finding")
router.register("notes", cases.NoteViewSet, basename="note")
router.register("tags", cases.TagViewSet, basename="tag")
router.register("tagged-items", cases.TaggedItemViewSet, basename="taggeditem")
router.register("bookmarks", cases.BookmarkViewSet, basename="bookmark")
router.register("evidence", evidence.EvidenceViewSet, basename="evidence")
router.register("reports", ReportViewSet, basename="report")

urlpatterns = [
    path("api/auth/csrf/", acc.CsrfView.as_view()),
    path("api/auth/login/", acc.LoginView.as_view()),
    path("api/auth/logout/", acc.LogoutView.as_view()),
    path("api/auth/me/", acc.MeView.as_view()),
    path("api/import-sources/", evidence.ImportSourcesView.as_view()),
    path("api/", include("apps.analysis.urls")),
    path("api/", include(router.urls)),
    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs/", SpectacularRedocView.as_view(url_name="schema")),
]
