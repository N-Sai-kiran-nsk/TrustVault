from django.contrib import admin

from .models import Document, DocumentShare


class DocumentShareInline(admin.TabularInline):
    model = DocumentShare
    extra = 0
    can_delete = False
    readonly_fields = [field.name for field in DocumentShare._meta.fields]


@admin.register(Document)
class DocumentAdmin(admin.ModelAdmin):
    """Read-only: all document mutations must go through the audited views."""

    list_display = (
        'title',
        'owner',
        'content_type',
        'file_size',
        'is_deleted',
        'uploaded_at',
    )
    search_fields = ('title', 'original_filename', 'owner__username')
    list_filter = ('content_type', 'is_deleted', 'uploaded_at')
    readonly_fields = [field.name for field in Document._meta.fields]
    inlines = [DocumentShareInline]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(DocumentShare)
class DocumentShareAdmin(admin.ModelAdmin):
    """Read-only: shares are only created/revoked by the audited views."""

    list_display = ('document', 'user', 'permission', 'shared_by', 'created_at')
    search_fields = ('document__title', 'user__username')
    list_filter = ('permission', 'created_at')
    readonly_fields = [field.name for field in DocumentShare._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
