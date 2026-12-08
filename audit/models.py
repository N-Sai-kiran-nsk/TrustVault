import hashlib
import json

from django.conf import settings
from django.db import models
from django.utils import timezone

GENESIS_HASH = '0' * 64


class AuditAction(models.TextChoices):
    LOGIN = 'login', 'Login'
    LOGIN_FAILED = 'login_failed', 'Login failed'
    LOGIN_THROTTLED = 'login_throttled', 'Login throttled'
    LOGOUT = 'logout', 'Logout'
    REGISTER = 'register', 'Account registered'
    EMAIL_VERIFIED = 'email_verified', 'Email verified'
    UPLOAD = 'upload', 'Upload'
    SHARE = 'share', 'Share'
    REVOKE = 'revoke', 'Revoke'
    VIEW = 'view', 'View'
    DOWNLOAD = 'download', 'Download'
    DELETE = 'delete', 'Delete'
    ACCESS_DENIED = 'access_denied', 'Access denied'
    PASSWORD_RESET = 'password_reset', 'Password reset'
    RECOVERY_REQUESTED = 'recovery_requested', 'Recovery requested'
    RECOVERY_APPROVED = 'recovery_approved', 'Recovery approved'
    TRUSTED_CONTACT_ADDED = 'trusted_contact_added', 'Trusted contact added'
    TRUSTED_CONTACT_REMOVED = 'trusted_contact_removed', 'Trusted contact removed'


class AuditLogQuerySet(models.QuerySet):
    """Block bulk mutations that would bypass the hash-chain guards."""

    def _blocked(self, *args, **kwargs):
        raise ValueError(
            'Audit entries are append-only; use audit.services.record().'
        )

    def create(self, **kwargs):
        self._blocked()

    def update(self, **kwargs):
        self._blocked()

    def delete(self):
        self._blocked()

    def bulk_create(self, objs, *args, **kwargs):
        self._blocked()

    def bulk_update(self, objs, fields, *args, **kwargs):
        self._blocked()


class AuditLogManager(models.Manager.from_queryset(AuditLogQuerySet)):
    pass


class AuditLog(models.Model):
    """Append-only, tamper-evident audit entry.

    Each row stores the hash of the previous row (``prev_hash``) and a hash of
    its own contents (``entry_hash``). Changing any field of any row breaks the
    chain from that point forward, which :func:`audit.services.verify_chain`
    detects. Rows may be inserted but never updated or deleted through the ORM.
    """

    id = models.BigAutoField(primary_key=True)

    timestamp = models.DateTimeField(default=timezone.now, db_index=True)

    # PROTECT keeps a deleted account from mutating the hashed actor_id (which
    # would silently break the chain). Accounts with history are retained.
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='audit_entries',
    )
    # Snapshots so the record stays meaningful even if the user/account changes.
    actor_username = models.CharField(max_length=150, blank=True, default='')

    action = models.CharField(
        max_length=32,
        choices=AuditAction.choices,
        db_index=True,
    )

    document = models.ForeignKey(
        'documents.Document',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='audit_entries',
    )
    document_title = models.CharField(max_length=255, blank=True, default='')
    document_uuid = models.UUIDField(null=True, blank=True, db_index=True)

    target_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='audit_entries_about',
    )
    target_username = models.CharField(max_length=150, blank=True, default='')

    metadata = models.JSONField(default=dict, blank=True)

    prev_hash = models.CharField(max_length=64)
    entry_hash = models.CharField(max_length=64, unique=True)

    objects = AuditLogManager()

    class Meta:
        ordering = ['id']
        verbose_name = 'audit log entry'
        verbose_name_plural = 'audit log entries'

    def __str__(self):
        return f'#{self.pk} {self.action} by {self.actor_username or "unknown"}'

    def canonical_payload(self):
        """Deterministic representation of the fields covered by the hash."""
        data = {
            'prev_hash': self.prev_hash,
            'timestamp': self.timestamp.isoformat(),
            'actor_id': self.actor_id,
            'actor_username': self.actor_username,
            'action': self.action,
            'document_id': str(self.document_uuid) if self.document_uuid else None,
            'document_title': self.document_title,
            'target_user_id': self.target_user_id,
            'target_username': self.target_username,
            'metadata': self.metadata or {},
        }
        return json.dumps(
            data,
            sort_keys=True,
            separators=(',', ':'),
            default=str,
        )

    def compute_hash(self):
        return hashlib.sha256(
            self.canonical_payload().encode('utf-8')
        ).hexdigest()

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError(
                'Audit entries are append-only and cannot be modified.'
            )
        if not self.prev_hash:
            self.prev_hash = GENESIS_HASH
        if not self.entry_hash:
            self.entry_hash = self.compute_hash()
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError('Audit entries are append-only and cannot be deleted.')
