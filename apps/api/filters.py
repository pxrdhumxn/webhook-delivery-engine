import django_filters

from apps.webhooks.models import Delivery, Endpoint, Event


class EndpointFilter(django_filters.FilterSet):
    status = django_filters.ChoiceFilter(choices=Endpoint.Status.choices)

    class Meta:
        model = Endpoint
        fields = ["status"]


class EventFilter(django_filters.FilterSet):
    event_type = django_filters.CharFilter(field_name="event_type", lookup_expr="icontains")
    date_from = django_filters.IsoDateTimeFilter(field_name="created_at", lookup_expr="gte")
    date_to = django_filters.IsoDateTimeFilter(field_name="created_at", lookup_expr="lte")

    class Meta:
        model = Event
        fields = ["event_type", "date_from", "date_to"]


class DeliveryFilter(django_filters.FilterSet):
    status = django_filters.ChoiceFilter(choices=Delivery.Status.choices)
    endpoint = django_filters.UUIDFilter(field_name="endpoint_id")
    event = django_filters.UUIDFilter(field_name="event_id")
    is_replay = django_filters.BooleanFilter(field_name="is_replay")
    date_from = django_filters.IsoDateTimeFilter(field_name="created_at", lookup_expr="gte")
    date_to = django_filters.IsoDateTimeFilter(field_name="created_at", lookup_expr="lte")

    class Meta:
        model = Delivery
        fields = ["status", "endpoint", "event", "is_replay", "date_from", "date_to"]
