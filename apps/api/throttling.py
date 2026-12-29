from rest_framework.throttling import UserRateThrottle


class EventPublishThrottle(UserRateThrottle):
    scope = "events_publish"


class DeliveryReplayThrottle(UserRateThrottle):
    scope = "delivery_replay"
