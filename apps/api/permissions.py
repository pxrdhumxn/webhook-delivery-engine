from rest_framework import permissions


class IsOwner(permissions.BasePermission):
    """Defense-in-depth owner check (in addition to owner-filtered querysets)."""

    def has_object_permission(self, request, view, obj) -> bool:
        return getattr(obj, "owner_id", None) == request.user.pk
