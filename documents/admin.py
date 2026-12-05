from django.contrib import admin

from .models import Document, DocumentShare


class DocumentShareInline(admin.TabularInline):
    model = DocumentShare
    extra = 0
    readonly_fields = ('created_at', 'updated_at')


@admin.register(Document)
class DocumentAdmin(admin.ModelAdmin):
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
    readonly_fields = ('id', 'uploaded_at', 'updated_at')
    inlines = [DocumentShareInline]


@admin.register(DocumentShare)
class DocumentShareAdmin(admin.ModelAdmin):
    list_display = ('document', 'user', 'permission', 'shared_by', 'created_at')
    search_fields = ('document__title', 'user__username')
    list_filter = ('permission', 'created_at')
