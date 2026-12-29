from django.contrib import admin
from rest_framework.authtoken.models import Token

try:
    admin.site.unregister(Token)
except admin.sites.NotRegistered:
    pass


@admin.register(Token)
class SafeTokenAdmin(admin.ModelAdmin):
    """Show masked token prefix in Django admin instead of full raw keys."""

    list_display = ("user", "masked_key", "created")
    search_fields = ("user__username", "user__email")
    readonly_fields = ("user", "masked_key", "created")
    exclude = ("key",)

    @admin.display(description="Token")
    def masked_key(self, obj: Token) -> str:
        if not obj.key:
            return "-"
        return f"{obj.key[:4]}…{obj.key[-4:]}"

    def has_add_permission(self, request):
        return False
