"""Domain exceptions for the Webhook Delivery Engine."""


class WebhookEngineError(Exception):
    """Base domain exception."""


class ValidationError(WebhookEngineError):
    """Input validation failed."""


class BlockedDestinationError(WebhookEngineError):
    """Destination URL violates SSRF or protocol restrictions."""


class IdempotencyConflictError(WebhookEngineError):
    """An Idempotency-Key was reused with a different event type or payload."""


class InvalidStateTransitionError(WebhookEngineError):
    """Requested action is not valid for the resource's current state."""


class ReplayRateLimitError(WebhookEngineError):
    """Manual replay rate limit exceeded."""


class EncryptionConfigurationError(WebhookEngineError):
    """Signing secret encryption key is missing or invalid."""
