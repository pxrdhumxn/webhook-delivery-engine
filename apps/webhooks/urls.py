from django.urls import path

from . import views

app_name = "webhooks"

urlpatterns = [
    path("", views.dashboard_view, name="dashboard"),
    # Endpoints
    path("endpoints/", views.endpoint_list_view, name="endpoint_list"),
    path("endpoints/new/", views.endpoint_create_view, name="endpoint_create"),
    path("endpoints/<uuid:endpoint_id>/", views.endpoint_detail_view, name="endpoint_detail"),
    path("endpoints/<uuid:endpoint_id>/edit/", views.endpoint_edit_view, name="endpoint_edit"),
    path("endpoints/<uuid:endpoint_id>/pause/", views.endpoint_pause_view, name="endpoint_pause"),
    path("endpoints/<uuid:endpoint_id>/resume/", views.endpoint_resume_view, name="endpoint_resume"),
    path("endpoints/<uuid:endpoint_id>/rotate-secret/", views.endpoint_rotate_secret_view, name="endpoint_rotate_secret"),
    path("endpoints/<uuid:endpoint_id>/delete/", views.endpoint_delete_view, name="endpoint_delete"),
    # Events
    path("publish/", views.publish_event_view, name="publish_event"),
    path("events/", views.event_list_view, name="event_list"),
    path("events/<uuid:event_id>/", views.event_detail_view, name="event_detail"),
    # Deliveries
    path("deliveries/", views.delivery_list_view, name="delivery_list"),
    path("deliveries/<uuid:delivery_id>/", views.delivery_detail_view, name="delivery_detail"),
    path("deliveries/<uuid:delivery_id>/replay/", views.delivery_replay_view, name="delivery_replay"),
    # Settings & Docs
    path("settings/api/", views.api_access_view, name="api_access"),
    path("docs/", views.docs_view, name="docs"),
]
