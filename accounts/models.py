import hashlib
import secrets
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone


class EmailOTP(models.Model):
    class Purpose(models.TextChoices):
        EMAIL_VERIFY = 'email_verify', 'Email verification'
        LOGIN_2FA = 'login_2fa', 'Login 2FA'
        PASSWORD_RESET = 'password_reset', 'Password reset'

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='email_otps',
    )
    purpose = models.CharField(max_length=32, choices=Purpose.choices)
    code_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    attempts = models.PositiveSmallIntegerField(default=0)
    is_used = models.BooleanField(default=False)
    last_sent_at = models.DateTimeField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        indexes = [
            models.Index(fields=['user', 'purpose', 'is_used']),
            models.Index(fields=['expires_at']),
        ]

    def __str__(self):
        return f'{self.user_id}:{self.purpose}:{self.is_used}'

    @staticmethod
    def hash_code(code: str) -> str:
        return hashlib.sha256((code or '').encode('utf-8')).hexdigest()

    @classmethod
    def create_otp(cls, user, purpose, *, ttl_minutes=10, metadata=None):
        code = f'{secrets.randbelow(10**6):06d}'
        otp = cls.objects.create(
            user=user,
            purpose=purpose,
            code_hash=cls.hash_code(code),
            expires_at=timezone.now() + timedelta(minutes=ttl_minutes),
            metadata=metadata or {},
            last_sent_at=timezone.now(),
        )
        return otp, code

    def is_expired(self):
        return timezone.now() >= self.expires_at

    def can_attempt(self, max_attempts=5):
        return (not self.is_used) and (not self.is_expired()) and self.attempts < max_attempts

    def verify(self, code: str, max_attempts=5) -> bool:
        if not self.can_attempt(max_attempts=max_attempts):
            return False
        self.attempts += 1
        matched = secrets.compare_digest(self.code_hash, self.hash_code((code or '').strip()))
        if matched:
            self.is_used = True
        self.save(update_fields=['attempts', 'is_used'])
        return matched


class TrustedContact(models.Model):
    """A peer who can confirm this user's identity for account recovery."""

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='trusted_contacts',
    )
    contact = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='trusted_for',
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=['owner', 'contact'], name='unique_trusted_contact'),
        ]
        indexes = [models.Index(fields=['owner'])]

    def __str__(self):
        return f'{self.owner_id} trusts {self.contact_id}'


class PeerRecoveryRequest(models.Model):
    class Status(models.TextChoices):
        PENDING = 'pending', 'Pending'
        APPROVED = 'approved', 'Approved'
        USED = 'used', 'Used'
        EXPIRED = 'expired', 'Expired'
        CANCELLED = 'cancelled', 'Cancelled'

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='peer_recovery_requests',
    )
    token = models.CharField(max_length=64, unique=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='peer_recovery_approvals',
    )
    approved_at = models.DateTimeField(null=True, blank=True)
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [
            models.Index(fields=['owner', 'status']),
            models.Index(fields=['token']),
        ]

    def __str__(self):
        return f'peer-recovery:{self.owner_id}:{self.status}'

    @classmethod
    def create_for(cls, user, *, ttl_minutes=30):
        now = timezone.now()
        existing = (
            cls.objects.filter(
                owner=user,
                status__in=[cls.Status.PENDING, cls.Status.APPROVED],
                expires_at__gt=now,
            )
            .order_by('-created_at')
            .first()
        )
        if existing:
            return existing
        cls.objects.filter(
            owner=user,
            status__in=[cls.Status.PENDING, cls.Status.APPROVED],
        ).update(status=cls.Status.CANCELLED)
        return cls.objects.create(
            owner=user,
            token=secrets.token_urlsafe(24),
            expires_at=now + timedelta(minutes=ttl_minutes),
        )

    def is_expired(self):
        return timezone.now() >= self.expires_at

    def refresh_status(self):
        if self.status in (self.Status.PENDING, self.Status.APPROVED) and self.is_expired():
            self.status = self.Status.EXPIRED
            self.save(update_fields=['status'])
        return self.status

    def can_approve(self):
        return self.refresh_status() == self.Status.PENDING

    def approve(self, contact_user):
        if not self.can_approve():
            return False
        self.status = self.Status.APPROVED
        self.approved_by = contact_user
        self.approved_at = timezone.now()
        self.save(update_fields=['status', 'approved_by', 'approved_at'])
        return True

    def can_use(self):
        return self.refresh_status() == self.Status.APPROVED

    def mark_used(self):
        if not self.can_use():
            return False
        self.status = self.Status.USED
        self.used_at = timezone.now()
        self.save(update_fields=['status', 'used_at'])
        return True
