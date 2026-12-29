from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import DashboardSummaryAPIView, DeliveryViewSet, EndpointViewSet, EventViewSet

router = DefaultRouter()
router.register("endpoints", EndpointViewSet, basename="api-endpoint")
router.register("events", EventViewSet, basename="api-event")
router.register("deliveries", DeliveryViewSet, basename="api-delivery")

urlpatterns = [
    path("dashboard/summary/", DashboardSummaryAPIView.as_view(), name="api-dashboard-summary"),
    path("", include(router.urls)),
]
