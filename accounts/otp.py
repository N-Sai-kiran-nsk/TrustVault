import logging
from datetime import timedelta

from django.conf import settings
from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.utils import timezone

from .models import EmailOTP

logger = logging.getLogger(__name__)


def _now():
    return timezone.now()


def _cooldown_seconds():
    return int(getattr(settings, 'EMAIL_OTP_RESEND_SECONDS', 60))


def _max_attempts():
    return int(getattr(settings, 'EMAIL_OTP_MAX_ATTEMPTS', 5))


def _ttl_minutes(purpose):
    defaults = {
        EmailOTP.Purpose.EMAIL_VERIFY: int(getattr(settings, 'EMAIL_VERIFY_TTL_MINUTES', 30)),
        EmailOTP.Purpose.LOGIN_2FA: int(getattr(settings, 'LOGIN_2FA_TTL_MINUTES', 10)),
        EmailOTP.Purpose.PASSWORD_RESET: int(getattr(settings, 'PASSWORD_RESET_TTL_MINUTES', 15)),
    }
    return defaults.get(purpose, 10)


def can_send_otp(user, purpose):
    otp = (
        EmailOTP.objects.filter(user=user, purpose=purpose, is_used=False)
        .order_by('-created_at')
        .first()
    )
    if not otp or not otp.last_sent_at:
        return True, 0
    elapsed = (_now() - otp.last_sent_at).total_seconds()
    remaining = int(_cooldown_seconds() - elapsed)
    return remaining <= 0, max(0, remaining)


def invalidate_otps(user, purpose):
    EmailOTP.objects.filter(user=user, purpose=purpose, is_used=False).update(is_used=True)


def issue_otp(user, purpose, *, metadata=None):
    ok, wait = can_send_otp(user, purpose)
    if not ok:
        return None, None, wait
    invalidate_otps(user, purpose)
    otp, code = EmailOTP.create_otp(
        user, purpose, ttl_minutes=_ttl_minutes(purpose), metadata=metadata or {}
    )
    return otp, code, 0


def send_otp_email(request, user, purpose, code):
    subject_map = {
        EmailOTP.Purpose.EMAIL_VERIFY: 'Verify your TrustVault email',
        EmailOTP.Purpose.LOGIN_2FA: 'Your TrustVault login code',
        EmailOTP.Purpose.PASSWORD_RESET: 'Your TrustVault password reset code',
    }
    subject = subject_map.get(purpose, 'Your TrustVault security code')
    context = {
        'user': user,
        'code': code,
        'purpose': purpose,
        'minutes': _ttl_minutes(purpose),
        'site_name': 'TrustVault',
    }
    body = render_to_string('accounts/emails/otp_email.txt', context)
    from_email = getattr(settings, 'DEFAULT_FROM_EMAIL', None)
    send_mail(subject, body, from_email, [user.email], fail_silently=False)
    logger.info('OTP email dispatched purpose=%s user_id=%s to=%s', purpose, user.pk, user.email)


def latest_valid_otp(user, purpose):
    return (
        EmailOTP.objects.filter(
            user=user,
            purpose=purpose,
            is_used=False,
            expires_at__gt=_now(),
        )
        .order_by('-created_at')
        .first()
    )


def verify_otp(user, purpose, code):
    otp = latest_valid_otp(user, purpose)
    if not otp:
        return False, 'Code is invalid or expired. Request a new one.'
    if not otp.can_attempt(max_attempts=_max_attempts()):
        return False, 'Code is invalid or expired. Request a new one.'
    ok = otp.verify(code, max_attempts=_max_attempts())
    if not ok:
        remaining = max(0, _max_attempts() - otp.attempts)
        if remaining == 0:
            otp.is_used = True
            otp.save(update_fields=['is_used'])
            return False, 'Too many incorrect attempts. Request a new code.'
        return False, f'Incorrect code. {remaining} attempt(s) left.'
    # invalidate any other active codes for same purpose
    EmailOTP.objects.filter(user=user, purpose=purpose, is_used=False).exclude(pk=otp.pk).update(is_used=True)
    return True, None
