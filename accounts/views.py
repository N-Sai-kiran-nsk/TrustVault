import logging
import secrets

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, get_user_model, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.views import PasswordResetView
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Q
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from audit.models import AuditAction
from audit.services import record
from documents.models import Document, DocumentShare

from . import throttle
from .forms import (
    EmailPasswordResetForm,
    OTPForm,
    OTPPasswordResetConfirmForm,
    PasswordResetRequestForm,
    PeerResetConfirmForm,
    PeerResetRequestForm,
    RegistrationForm,
    TrustedContactAddForm,
)
from .models import EmailOTP, PeerRecoveryRequest, TrustedContact
from .otp import invalidate_otps, issue_otp, send_otp_email, verify_otp

logger = logging.getLogger(__name__)
User = get_user_model()


class SafePasswordResetView(PasswordResetView):
    """Do not leak account existence; log delivery failures for operators."""

    form_class = EmailPasswordResetForm
    template_name = 'accounts/password_reset_form.html'
    email_template_name = 'accounts/password_reset_email.txt'
    subject_template_name = 'accounts/password_reset_subject.txt'
    success_url = reverse_lazy('password_reset_done')

    def form_valid(self, form):
        email = (form.cleaned_data.get('email') or '').strip().lower()
        if not settings.DEBUG and 'console' in str(settings.EMAIL_BACKEND).lower():
            logger.warning(
                'Password reset requested while EMAIL_BACKEND=%s in DEBUG=False; '
                'configure BREVO_API_KEY / RESEND_API_KEY (recommended on Render free tier) or SMTP.',
                settings.EMAIL_BACKEND,
            )
        try:
            response = super().form_valid(form)
        except Exception:
            logger.exception('Password reset email delivery failed for email=%s', email)
            if settings.DEBUG:
                messages.error(
                    self.request,
                    'Could not send reset email. Check BREVO_API_KEY / RESEND_API_KEY or '
                    'EMAIL_HOST/EMAIL_HOST_USER/EMAIL_HOST_PASSWORD/port/TLS.',
                )
            else:
                messages.error(
                    self.request,
                    'Could not send reset email right now. Try trusted-contact recovery or contact support.',
                )
            return redirect('password_reset_email')
        if settings.DEBUG and 'console' in str(settings.EMAIL_BACKEND).lower():
            messages.info(self.request, 'Dev mode: password reset email was printed to the server console.')
        return response


def _safe_next(request):
    candidate = request.POST.get('next') or request.GET.get('next') or ''
    if candidate and url_has_allowed_host_and_scheme(
        candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return candidate
    return ''


def _client_ip(request):
    return request.META.get('REMOTE_ADDR', '') or 'unknown'


def _mask_email(email):
    email = (email or '').strip()
    if '@' not in email:
        return 'your email'
    name, domain = email.split('@', 1)
    if len(name) <= 2:
        masked = name[:1] + '*'
    else:
        masked = name[0] + ('*' * (len(name) - 2)) + name[-1]
    return f'{masked}@{domain}'


def _send_purpose_otp(request, user, purpose):
    otp, code, wait = issue_otp(
        user, purpose, metadata={'ip': _client_ip(request)}
    )
    if wait:
        return False, wait
    try:
        send_otp_email(request, user, purpose, code)
    except Exception:
        logger.exception('OTP email send failed purpose=%s user_id=%s', purpose, user.pk)
        if otp:
            otp.is_used = True
            otp.save(update_fields=['is_used'])
        raise
    return True, 0


def _find_user_by_identifier(identifier):
    identifier = (identifier or '').strip()
    if not identifier:
        return None
    if '@' in identifier:
        matches = list(User.objects.filter(email__iexact=identifier, is_active=True)[:2])
        if len(matches) == 1:
            return matches[0]
        return None
    return User.objects.filter(username__iexact=identifier, is_active=True).first()


def register_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')

    if request.method == 'POST':
        form = RegistrationForm(request.POST)
        if form.is_valid():
            user = form.save()
            try:
                _send_purpose_otp(request, user, EmailOTP.Purpose.EMAIL_VERIFY)
            except Exception:
                if settings.DEBUG:
                    messages.error(request, 'Account created but verification email failed. Check EMAIL_* settings or use console backend.')
                else:
                    messages.error(request, 'Account created but verification email could not be sent. Contact administrator.')
                request.session['pending_verify_user_id'] = user.pk
                return redirect('verify_email')
            request.session['pending_verify_user_id'] = user.pk
            messages.success(request, 'Account created. Enter the verification code sent to your email.')
            return redirect('verify_email')
    else:
        form = RegistrationForm()

    return render(request, 'accounts/register.html', {'form': form})


def verify_email_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    user_id = request.session.get('pending_verify_user_id')
    user = User.objects.filter(pk=user_id, is_active=False).first() if user_id else None
    if not user or not user.email:
        messages.error(request, 'No pending email verification found. Please log in or register.')
        return redirect('login')

    ip = _client_ip(request)
    throttle_key = f'verify:{user.pk}'
    if throttle.is_locked(ip, throttle_key):
        messages.error(request, 'Too many incorrect codes. Please try again in a few minutes.')
        form = OTPForm()
        return render(request, 'accounts/verify_otp.html', {
            'form': form,
            'title': 'Verify your email',
            'heading': 'Verify your email',
            'message': f'Enter the 6-digit code sent to {_mask_email(user.email)}.',
            'resend_action': reverse_lazy('verify_email'),
            'resend_seconds': getattr(settings, 'EMAIL_OTP_RESEND_SECONDS', 60),
        }, status=429)

    if request.method == 'POST':
        if 'resend' in request.POST:
            try:
                ok, wait = _send_purpose_otp(request, user, EmailOTP.Purpose.EMAIL_VERIFY)
            except Exception:
                messages.error(request, 'Could not send verification email. Check email configuration.')
                return redirect('verify_email')
            if not ok:
                messages.error(request, f'Please wait {wait}s before requesting another code.')
            else:
                messages.success(request, 'A new verification code was sent.')
            return redirect('verify_email')

        form = OTPForm(request.POST)
        if form.is_valid():
            ok, err = verify_otp(user, EmailOTP.Purpose.EMAIL_VERIFY, form.cleaned_data['code'])
            if ok:
                user.is_active = True
                user.save(update_fields=['is_active'])
                request.session.pop('pending_verify_user_id', None)
                throttle.clear_failures(ip, throttle_key)
                messages.success(request, 'Email verified. You can now log in.')
                return redirect('login')
            throttle.record_failure(ip, throttle_key)
            record(action=AuditAction.LOGIN_FAILED, actor=None, actor_username=user.username[:150], metadata={'ip': ip, 'stage': 'email_verify'})
            if throttle.is_locked(ip, throttle_key):
                messages.error(request, 'Too many incorrect codes. Please try again in a few minutes.')
                return render(request, 'accounts/verify_otp.html', {
                    'form': form,
                    'title': 'Verify your email',
                    'heading': 'Verify your email',
                    'message': f'Enter the 6-digit code sent to {_mask_email(user.email)}.',
                    'resend_action': reverse_lazy('verify_email'),
                    'resend_seconds': getattr(settings, 'EMAIL_OTP_RESEND_SECONDS', 60),
                }, status=429)
            messages.error(request, err)
    else:
        form = OTPForm()

    return render(request, 'accounts/verify_otp.html', {
        'form': form,
        'title': 'Verify your email',
        'heading': 'Verify your email',
        'message': f'Enter the 6-digit code sent to {_mask_email(user.email)}.',
        'resend_action': reverse_lazy('verify_email'),
        'resend_seconds': getattr(settings, 'EMAIL_OTP_RESEND_SECONDS', 60),
    })


def _inactive_password_match(username, password):
    """Return an inactive user only when the submitted password is correct.

    This keeps wrong-password attempts indistinguishable from normal failures
    while allowing a safe resend path for unverified accounts.
    """
    from django.contrib.auth import get_user_model
    UserModel = get_user_model()
    identifier = (username or '').strip()
    if not identifier or not password:
        return None
    candidates = UserModel._default_manager.filter(
        Q(**{f'{UserModel.USERNAME_FIELD}__iexact': identifier}) | Q(email__iexact=identifier),
        is_active=False,
    ).exclude(email='').order_by('pk')[:2]
    users = list(candidates)
    if len(users) != 1:
        return None
    user = users[0]
    return user if user.check_password(password) else None


def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')

    next_url = _safe_next(request)

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()[:254]
        password = request.POST.get('password', '')
        ip = _client_ip(request)

        if throttle.is_locked(ip, username):
            logger.warning('Login throttled for ip=%s username=%r', ip, username[:150])
            messages.error(request, 'Too many failed login attempts. Please try again in a few minutes.')
            return render(request, 'accounts/login.html', {'next': next_url, 'username': username}, status=429)

        user = authenticate(request, username=username, password=password)

        if user is not None:
            if getattr(settings, 'REQUIRE_LOGIN_2FA', True) and user.email:
                request.session['pending_2fa_user_id'] = user.pk
                request.session['pending_2fa_next'] = next_url
                try:
                    ok, _ = _send_purpose_otp(request, user, EmailOTP.Purpose.LOGIN_2FA)
                    if not ok:
                        messages.info(request, 'Enter the login code already sent to your email.')
                    else:
                        messages.info(request, f'Enter the login code sent to {_mask_email(user.email)}.')
                except Exception:
                    request.session.pop('pending_2fa_user_id', None)
                    request.session.pop('pending_2fa_next', None)
                    messages.error(request, 'Could not send login code. Check email configuration.')
                    return render(request, 'accounts/login.html', {'next': next_url, 'username': username})
                return redirect('login_2fa')

            login(request, user)
            throttle.clear_failures(ip, username)
            record(action=AuditAction.LOGIN, actor=user, metadata={'ip': ip, 'method': 'password'})
            return redirect(next_url or 'dashboard')

        inactive_user = _inactive_password_match(username, password)
        if inactive_user is not None:
            request.session['pending_verify_user_id'] = inactive_user.pk
            try:
                _send_purpose_otp(request, inactive_user, EmailOTP.Purpose.EMAIL_VERIFY)
                messages.info(request, 'Please verify your email. A code was sent.')
            except Exception:
                messages.error(request, 'Email not verified and verification email could not be sent.')
            return redirect('verify_email')

        throttle.record_failure(ip, username)
        record(action=AuditAction.LOGIN_FAILED, actor=None, actor_username=username[:150], metadata={'ip': ip})
        messages.error(request, 'Invalid username or password.')
        return render(request, 'accounts/login.html', {'next': next_url, 'username': username})

    return render(request, 'accounts/login.html', {'next': next_url})


def login_2fa_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    user_id = request.session.get('pending_2fa_user_id')
    user = User.objects.filter(pk=user_id, is_active=True).first() if user_id else None
    if not user:
        messages.error(request, 'Login session expired. Please sign in again.')
        return redirect('login')

    ip = _client_ip(request)
    throttle_key = f'2fa:{user.pk}'
    if throttle.is_locked(ip, throttle_key):
        messages.error(request, 'Too many incorrect codes. Please try again in a few minutes.')
        form = OTPForm()
        return render(request, 'accounts/verify_otp.html', {
            'form': form,
            'title': 'Two-factor verification',
            'heading': 'Two-factor verification',
            'message': f'Enter the 6-digit login code sent to {_mask_email(user.email)}.',
            'resend_action': reverse_lazy('login_2fa'),
            'resend_seconds': getattr(settings, 'EMAIL_OTP_RESEND_SECONDS', 60),
        }, status=429)

    if request.method == 'POST':
        if 'resend' in request.POST:
            try:
                ok, wait = _send_purpose_otp(request, user, EmailOTP.Purpose.LOGIN_2FA)
            except Exception:
                messages.error(request, 'Could not send login code. Check email configuration.')
                return redirect('login_2fa')
            if not ok:
                messages.error(request, f'Please wait {wait}s before requesting another code.')
            else:
                messages.success(request, 'A new login code was sent.')
            return redirect('login_2fa')

        form = OTPForm(request.POST)
        if form.is_valid():
            ok, err = verify_otp(user, EmailOTP.Purpose.LOGIN_2FA, form.cleaned_data['code'])
            if ok:
                login(request, user, backend='accounts.backends.EmailOrUsernameBackend')
                throttle.clear_failures(ip, throttle_key)
                record(action=AuditAction.LOGIN, actor=user, metadata={'ip': ip, 'method': 'password+email_otp'})
                next_url = request.session.pop('pending_2fa_next', '') or 'dashboard'
                request.session.pop('pending_2fa_user_id', None)
                return redirect(next_url)
            throttle.record_failure(ip, throttle_key)
            record(action=AuditAction.LOGIN_FAILED, actor=None, actor_username=user.username[:150], metadata={'ip': ip, 'stage': 'login_2fa'})
            if throttle.is_locked(ip, throttle_key):
                messages.error(request, 'Too many incorrect codes. Please try again in a few minutes.')
                return render(request, 'accounts/verify_otp.html', {
                    'form': form,
                    'title': 'Two-factor verification',
                    'heading': 'Two-factor verification',
                    'message': f'Enter the 6-digit login code sent to {_mask_email(user.email)}.',
                    'resend_action': reverse_lazy('login_2fa'),
                    'resend_seconds': getattr(settings, 'EMAIL_OTP_RESEND_SECONDS', 60),
                }, status=429)
            messages.error(request, err)
    else:
        form = OTPForm()

    return render(request, 'accounts/verify_otp.html', {
        'form': form,
        'title': 'Two-factor verification',
        'heading': 'Two-factor verification',
        'message': f'Enter the 6-digit login code sent to {_mask_email(user.email)}.',
        'resend_action': reverse_lazy('login_2fa'),
        'resend_seconds': getattr(settings, 'EMAIL_OTP_RESEND_SECONDS', 60),
    })


@login_required
def logout_view(request):
    if request.method == 'POST':
        record(
            action=AuditAction.LOGOUT,
            actor=request.user,
            metadata={'ip': request.META.get('REMOTE_ADDR', '')},
        )
        logout(request)
        messages.success(request, 'You have been logged out successfully.')
        return redirect('login')
    return redirect('dashboard')


@never_cache
@login_required
def dashboard_view(request):
    from django.utils import timezone
    now = timezone.now()
    active_share_q = Q(expires_at__isnull=True) | Q(expires_at__gt=now)
    owned_count = Document.objects.filter(owner=request.user, is_deleted=False).count()
    shared_count = DocumentShare.objects.filter(active_share_q, user=request.user, document__is_deleted=False).count()
    trusted_contacts_count = TrustedContact.objects.filter(owner=request.user).count()
    recent_owned = Document.objects.filter(owner=request.user, is_deleted=False)[:5]
    recent_shared = (
        DocumentShare.objects
        .filter(active_share_q, user=request.user, document__is_deleted=False)
        .select_related('document', 'document__owner')[:5]
    )
    pending = PeerRecoveryRequest.objects.filter(
        owner__trusted_contacts__contact=request.user,
        status=PeerRecoveryRequest.Status.PENDING,
    ).select_related('owner').order_by('-created_at')[:10]
    pending_recovery_approvals = [r for r in pending if not r.is_expired()]

    from audit.models import AuditLog
    audit_entries = AuditLog.objects.select_related('actor', 'document', 'target_user')
    if not (request.user.is_staff or request.user.is_superuser):
        owned_doc_ids = Document.objects.filter(owner=request.user).values_list('id', flat=True)
        audit_entries = audit_entries.filter(Q(document_id__in=owned_doc_ids) | Q(document__isnull=True, actor=request.user))
    audit_total_count = audit_entries.count()
    recent_audit = list(audit_entries.order_by('-id')[:5])

    return render(
        request,
        'accounts/dashboard.html',
        {
            'owned_count': owned_count,
            'shared_count': shared_count,
            'trusted_contacts_count': trusted_contacts_count,
            'audit_total_count': audit_total_count,
            'recent_owned': recent_owned,
            'recent_shared': recent_shared,
            'pending_recovery_approvals': pending_recovery_approvals,
            'recent_audit': recent_audit,
        },
    )


def password_reset_hub(request):
    return render(request, 'accounts/password_reset_hub.html')


def password_reset_otp_request(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    if request.method == 'POST':
        form = PasswordResetRequestForm(request.POST)
        if form.is_valid():
            identifier = form.cleaned_data['identifier']
            ip = _client_ip(request)
            throttle_key = f'pwreset:{identifier.lower()}'
            if throttle.is_locked(ip, throttle_key):
                messages.error(request, 'Too many reset attempts. Please try again in a few minutes.')
                return render(request, 'accounts/password_reset_otp.html', {'form': form}, status=429)
            throttle.record_failure(ip, throttle_key)

            user = _find_user_by_identifier(identifier)
            request.session['pwreset_started'] = True
            if user and user.email:
                try:
                    ok, wait = _send_purpose_otp(request, user, EmailOTP.Purpose.PASSWORD_RESET)
                    request.session['pwreset_user_id'] = user.pk
                    if ok:
                        messages.success(request, f'A reset code was sent to {_mask_email(user.email)}.')
                        if settings.DEBUG and 'console' in str(settings.EMAIL_BACKEND).lower():
                            messages.info(request, 'Development mode: the code was printed in the server terminal (console email backend).')
                    else:
                        messages.info(request, f'A code was already sent. Please wait {wait}s before requesting another.')
                    return redirect('password_reset_otp_confirm')
                except Exception:
                    logger.exception('Password reset OTP send failed user_id=%s', user.pk)
                    if settings.DEBUG:
                        messages.error(request, 'Could not send reset code. Check email configuration.')
                    else:
                        messages.error(request, 'Could not send reset code right now. Try the email-link option or contact support.')
                    return redirect('password_reset_otp')
            # do not leak existence
            request.session.pop('pwreset_user_id', None)
            messages.success(request, 'If a matching account with a verified email exists, a reset code was sent.')
            return redirect('password_reset_otp_confirm')
    else:
        form = PasswordResetRequestForm()
    return render(request, 'accounts/password_reset_otp.html', {'form': form})


def password_reset_otp_confirm(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    if not request.session.get('pwreset_started'):
        messages.info(request, 'Start by entering your email or username to receive a reset code.')
        return redirect('password_reset_otp')

    user_id = request.session.get('pwreset_user_id')
    user = User.objects.filter(pk=user_id, is_active=True).first() if user_id else None
    ip = _client_ip(request)
    throttle_key = f'pwreset-confirm:{user.pk if user else "anon"}'
    context = {
        'masked_email': _mask_email(user.email) if user and user.email else 'your email',
        'resend_seconds': getattr(settings, 'EMAIL_OTP_RESEND_SECONDS', 60),
    }

    if request.method == 'POST':
        if 'resend' in request.POST:
            if throttle.is_locked(ip, throttle_key):
                messages.error(request, 'Too many incorrect codes. Please try again in a few minutes.')
                return render(request, 'accounts/password_reset_otp_confirm.html', {'form': OTPPasswordResetConfirmForm(), **context}, status=429)
            if user and user.email:
                try:
                    ok, wait = _send_purpose_otp(request, user, EmailOTP.Purpose.PASSWORD_RESET)
                    if ok:
                        messages.success(request, 'A new reset code was sent.')
                    else:
                        messages.error(request, f'Please wait {wait}s before requesting another code.')
                except Exception:
                    messages.error(request, 'Could not send reset code. Check email configuration.')
            else:
                messages.success(request, 'If a matching account exists, a new code was sent.')
            return redirect('password_reset_otp_confirm')

        form = OTPPasswordResetConfirmForm(request.POST)
        if form.is_valid():
            if throttle.is_locked(ip, throttle_key):
                messages.error(request, 'Too many incorrect codes. Please try again in a few minutes.')
                return render(request, 'accounts/password_reset_otp_confirm.html', {'form': form, **context}, status=429)
            if not user:
                throttle.record_failure(ip, throttle_key)
                record(action=AuditAction.LOGIN_FAILED, actor=None, actor_username='password_reset', metadata={'ip': ip, 'stage': 'password_reset_otp'})
                messages.error(request, 'Reset session expired. Please request a new code.')
                return redirect('password_reset_otp')
            # validate password BEFORE consuming code
            new_password = form.cleaned_data['new_password1']
            try:
                validate_password(new_password, user=user)
            except ValidationError as e:
                for msg in e.messages:
                    form.add_error('new_password1', msg)
                return render(request, 'accounts/password_reset_otp_confirm.html', {'form': form, **context})
            ok, err = verify_otp(user, EmailOTP.Purpose.PASSWORD_RESET, form.cleaned_data['code'])
            if not ok:
                throttle.record_failure(ip, throttle_key)
                record(action=AuditAction.LOGIN_FAILED, actor=None, actor_username=user.username[:150], metadata={'ip': ip, 'stage': 'password_reset_otp'})
                if throttle.is_locked(ip, throttle_key):
                    messages.error(request, 'Too many incorrect codes. Please try again in a few minutes.')
                    return render(request, 'accounts/password_reset_otp_confirm.html', {'form': form, **context}, status=429)
                messages.error(request, err)
                return render(request, 'accounts/password_reset_otp_confirm.html', {'form': form, **context})
            user.set_password(new_password)
            user.save(update_fields=['password'])
            invalidate_otps(user, EmailOTP.Purpose.PASSWORD_RESET)
            request.session.pop('pwreset_user_id', None)
            request.session.pop('pwreset_started', None)
            throttle.clear_failures(ip, throttle_key)
            record(action=AuditAction.PASSWORD_RESET, actor=user, metadata={'method': 'email_otp', 'ip': ip})
            messages.success(request, 'Password updated. You can now log in.')
            return redirect('login')
    else:
        form = OTPPasswordResetConfirmForm()

    return render(request, 'accounts/password_reset_otp_confirm.html', {'form': form, **context})


# --- Peer / trusted-contact recovery ---

def password_reset_peer_request(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    if request.method == 'POST':
        form = PeerResetRequestForm(request.POST)
        if form.is_valid():
            ip = _client_ip(request)
            username = form.cleaned_data['username'].strip()
            throttle_key = f'peer-reset:{username.lower()}'
            if throttle.is_locked(ip, throttle_key):
                messages.error(request, 'Too many recovery attempts. Please try again in a few minutes.')
                return render(request, 'accounts/password_reset_peer.html', {'form': form}, status=429)
            throttle.record_failure(ip, throttle_key)

            user = User.objects.filter(username__iexact=username, is_active=True).first()
            request.session['peer_recovery_requested'] = True
            request.session.pop('peer_recovery_token', None)
            request.session.pop('peer_recovery_owner', None)
            request.session.pop('peer_recovery_secret', None)
            if user and TrustedContact.objects.filter(owner=user).exists():
                req = PeerRecoveryRequest.create_for(
                    user, ttl_minutes=int(getattr(settings, 'PEER_RECOVERY_TTL_MINUTES', 30))
                )
                request.session['peer_recovery_token'] = req.token
                request.session['peer_recovery_owner'] = user.username
                request.session['peer_recovery_secret'] = secrets.token_urlsafe(16)
            messages.info(request, 'If the account is eligible for peer recovery, a request was created. Ask a trusted contact to approve it, then check status from this browser.')
            return redirect('password_reset_peer')
    else:
        form = PeerResetRequestForm()
    return render(request, 'accounts/password_reset_peer.html', {'form': form})


def password_reset_peer_status(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    token = request.session.get('peer_recovery_token')
    if not token:
        messages.info(request, 'If a recovery request was created for an eligible account in this browser, ask a trusted contact to approve it before continuing.')
        return redirect('password_reset_peer')
    return redirect('password_reset_peer_wait', token=token)


def password_reset_peer_wait(request, token):
    if request.user.is_authenticated:
        return redirect('dashboard')
    req = PeerRecoveryRequest.objects.filter(token=token).select_related('owner').first()
    if not req:
        messages.error(request, 'Recovery request not found. Start again.')
        return redirect('password_reset_peer')
    req.refresh_status()
    if request.session.get('peer_recovery_token') != token:
        messages.error(request, 'Recovery session not found. Start the recovery request from this browser.')
        return redirect('password_reset_peer')
    return render(request, 'accounts/password_reset_peer_wait.html', {
        'recovery': req,
        'owner_username': req.owner.username,
        'can_confirm': req.status == PeerRecoveryRequest.Status.APPROVED,
    })


def password_reset_peer_confirm(request, token):
    if request.user.is_authenticated:
        return redirect('dashboard')
    req = PeerRecoveryRequest.objects.filter(token=token).select_related('owner').first()
    if not req:
        messages.error(request, 'Recovery request not found. Start again.')
        return redirect('password_reset_peer')
    req.refresh_status()
    if request.session.get('peer_recovery_token') != token:
        messages.error(request, 'Recovery session not found. Start the recovery request from this browser.')
        return redirect('password_reset_peer')
    if req.status != PeerRecoveryRequest.Status.APPROVED:
        if req.status == PeerRecoveryRequest.Status.PENDING:
            messages.error(request, 'This recovery request is not approved yet.')
            return redirect('password_reset_peer_wait', token=token)
        messages.error(request, 'This recovery request is no longer valid. Please start again.')
        return redirect('password_reset_peer')

    if request.method == 'POST':
        form = PeerResetConfirmForm(request.POST)
        if form.is_valid():
            ip = _client_ip(request)
            throttle_key = f'peer-confirm:{token}'
            if throttle.is_locked(ip, throttle_key):
                messages.error(request, 'Too many attempts. Please try again in a few minutes.')
                return render(request, 'accounts/password_reset_peer_confirm.html', {'form': form, 'recovery': req}, status=429)
            expected_secret = request.session.get('peer_recovery_secret')
            if (not expected_secret
                    or form.cleaned_data['username'].strip().lower() != req.owner.username.lower()):
                throttle.record_failure(ip, throttle_key)
                form.add_error(None, 'Recovery details did not match. Start again from the same browser.')
            else:
                new_password = form.cleaned_data['new_password1']
                try:
                    validate_password(new_password, user=req.owner)
                except ValidationError as e:
                    for msg in e.messages:
                        form.add_error('new_password1', msg)
                    return render(request, 'accounts/password_reset_peer_confirm.html', {'form': form, 'recovery': req})
                with transaction.atomic():
                    locked = PeerRecoveryRequest.objects.select_for_update().get(pk=req.pk)
                    if not locked.can_use():
                        messages.error(request, 'This recovery request is no longer valid.')
                        return redirect('password_reset_peer')
                    user = locked.owner
                    user.set_password(new_password)
                    user.save(update_fields=['password'])
                    locked.mark_used()
                throttle.clear_failures(ip, throttle_key)
                for k in ('peer_recovery_token', 'peer_recovery_owner', 'peer_recovery_secret', 'peer_recovery_request_id'):
                    request.session.pop(k, None)
                record(action=AuditAction.PASSWORD_RESET, actor=user, metadata={'method': 'peer_recovery', 'ip': _client_ip(request), 'approved_by': str(locked.approved_by_id)})
                messages.success(request, 'Password updated. You can now log in.')
                return redirect('login')
    else:
        form = PeerResetConfirmForm(initial={'username': req.owner.username})
    return render(request, 'accounts/password_reset_peer_confirm.html', {'form': form, 'recovery': req})


@login_required
def trusted_contacts_view(request):
    contacts = TrustedContact.objects.filter(owner=request.user).select_related('contact')
    add_form = TrustedContactAddForm()
    return render(request, 'accounts/trusted_contacts.html', {
        'contacts': contacts,
        'add_form': add_form,
    })


@login_required
@require_POST
def trusted_contact_add(request):
    form = TrustedContactAddForm(request.POST)
    if not form.is_valid():
        messages.error(request, 'Enter a valid username.')
        return redirect('trusted_contacts')
    username = form.cleaned_data['username'].strip()
    target = User.objects.filter(username=username, is_active=True).first()
    if target is None:
        matches = list(
            User.objects.filter(username__iexact=username, is_active=True).order_by('id')[:2]
        )
        if len(matches) > 1:
            messages.error(request, 'More than one account matches that username. Enter the exact username.')
            return redirect('trusted_contacts')
        target = matches[0] if matches else None
    if not target:
        messages.error(request, 'No active user with that username exists.')
        return redirect('trusted_contacts')
    # use exact stored username for display consistency
    if target.pk == request.user.pk:
        messages.error(request, 'You cannot add yourself as a trusted contact.')
        return redirect('trusted_contacts')
    obj, created = TrustedContact.objects.get_or_create(owner=request.user, contact=target)
    if created:
        messages.success(request, f'{target.username} added as a trusted contact.')
    else:
        messages.info(request, f'{target.username} is already a trusted contact.')
    return redirect('trusted_contacts')


@login_required
@require_POST
def trusted_contact_remove(request, contact_id):
    deleted, _ = TrustedContact.objects.filter(owner=request.user, contact_id=contact_id).delete()
    if deleted:
        messages.success(request, 'Trusted contact removed.')
    else:
        messages.error(request, 'Trusted contact not found.')
    return redirect('trusted_contacts')


@login_required
def recovery_approvals_view(request):
    pending = PeerRecoveryRequest.objects.filter(
        owner__trusted_contacts__contact=request.user,
        status=PeerRecoveryRequest.Status.PENDING,
    ).select_related('owner').order_by('-created_at')
    pending = [r for r in pending if not r.is_expired()]
    return render(request, 'accounts/recovery_approvals.html', {'pending_requests': pending})


@login_required
@require_POST
def approve_recovery(request, token):
    req = PeerRecoveryRequest.objects.filter(token=token).select_related('owner').first()
    if not req:
        messages.error(request, 'Recovery request not found.')
        return redirect('recovery_approvals')
    is_contact = TrustedContact.objects.filter(owner=req.owner, contact=request.user).exists()
    if not is_contact:
        messages.error(request, 'You are not authorized to approve this request.')
        return redirect('recovery_approvals')
    if req.approve(request.user):
        record(
            action=AuditAction.RECOVERY_APPROVED,
            actor=request.user,
            target_user=req.owner,
            metadata={'ip': _client_ip(request), 'request_id': req.pk},
        )
        messages.success(request, f'Recovery approved for {req.owner.username}. They can now set a new password.')
    else:
        messages.error(request, 'This request can no longer be approved (expired or already handled).')
    return redirect('recovery_approvals')
