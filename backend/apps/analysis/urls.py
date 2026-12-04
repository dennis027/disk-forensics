from django.urls import path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("volumes", views.VolumeViewSet, basename="volume")
router.register("fs-entries", views.FsEntryViewSet, basename="fsentry")
router.register("recovered", views.RecoveredViewSet, basename="recovered")
router.register("artifacts", views.ArtifactViewSet, basename="artifact")
router.register("artifact-sources", views.ArtifactSourceViewSet, basename="artifactsource")
router.register("timeline", views.TimelineViewSet, basename="timeline")
router.register("suspicious", views.SuspiciousViewSet, basename="suspicious")
router.register("yara-rules", views.YaraRuleSetViewSet, basename="yara")
router.register("jobs", views.JobViewSet, basename="job")
router.register("searches", views.SearchViewSet, basename="search")

urlpatterns = router.urls + [
    path("dashboard/", views.DashboardView.as_view()),
    path("correlations/", views.CorrelationView.as_view()),
    path("health/", views.HealthView.as_view()),
]
