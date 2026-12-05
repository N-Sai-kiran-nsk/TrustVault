from django.contrib import admin

from .models import AuditLog


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    """Read-only view. The audit trail is append-only through the app."""

    list_display = (
        'id',
        'timestamp',
        'action',
        'actor_username',
        'document_title',
        'target_username',
        'entry_hash',
    )
    list_filter = ('action', 'timestamp')
    search_fields = (
        'actor_username',
        'document_title',
        'target_username',
        'entry_hash',
    )
    readonly_fields = [field.name for field in AuditLog._meta.fields]
    ordering = ('-id',)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
