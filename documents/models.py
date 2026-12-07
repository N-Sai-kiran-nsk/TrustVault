import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone


class Document(models.Model):
    """A private file owned by exactly one user."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='owned_documents',
    )

    title = models.CharField(max_length=255)
    original_filename = models.CharField(max_length=255)
    storage_path = models.CharField(max_length=500, unique=True)
    content_type = models.CharField(max_length=100)
    file_size = models.PositiveBigIntegerField()

    # Soft delete keeps the row (and its audit history) intact while making
    # the document unreachable. Authorisation checks reject deleted documents.
    is_deleted = models.BooleanField(default=False, db_index=True)
    deleted_at = models.DateTimeField(null=True, blank=True)

    uploaded_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-uploaded_at']
        indexes = [
            models.Index(fields=['owner', 'is_deleted']),
        ]

    def __str__(self):
        return self.title


class DocumentShare(models.Model):
    """An explicit, revocable grant of access to a single document."""

    class Permission(models.TextChoices):
        VIEW = 'view', 'View'
        DOWNLOAD = 'download', 'Download'

    document = models.ForeignKey(
        Document,
        on_delete=models.CASCADE,
        related_name='shares',
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='received_shares',
    )
    permission = models.CharField(
        max_length=10,
        choices=Permission.choices,
        default=Permission.VIEW,
    )
    shared_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        related_name='shares_granted',
    )
    expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        constraints = [
            models.UniqueConstraint(
                fields=['document', 'user'],
                name='unique_share_per_document_user',
            ),
        ]
        indexes = [
            models.Index(fields=['user']),
        ]

    def __str__(self):
        return f'{self.user} -> {self.document} ({self.permission})'

    @property
    def is_expired(self):
        return bool(self.expires_at and self.expires_at <= timezone.now())
