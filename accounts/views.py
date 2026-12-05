import logging

from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache

from audit.models import AuditAction
from audit.services import record
from documents.models import Document, DocumentShare

from . import throttle
from .forms import RegistrationForm

logger = logging.getLogger(__name__)


def _safe_next(request):
    candidate = request.POST.get('next') or request.GET.get('next') or ''
    if candidate and url_has_allowed_host_and_scheme(
        candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return candidate
    return ''


def register_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')

    if request.method == 'POST':
        form = RegistrationForm(request.POST)

        if form.is_valid():
            form.save()
            messages.success(
                request,
                'Your account has been created successfully! Please log in.',
            )
            return redirect('login')
    else:
        form = RegistrationForm()

    return render(request, 'accounts/register.html', {'form': form})


def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')

    next_url = _safe_next(request)

    if request.method == 'POST':
        username = request.POST.get('username', '')
        password = request.POST.get('password', '')
        ip = request.META.get('REMOTE_ADDR', '') or 'unknown'

        if throttle.is_locked(ip, username):
            logger.warning(
                'Login throttled for ip=%s username=%r',
                ip,
                username[:150],
            )
            messages.error(
                request,
                'Too many failed login attempts. Please try again in a few '
                'minutes.',
            )
            return render(
                request,
                'accounts/login.html',
                {'next': next_url},
                status=429,
            )

        user = authenticate(request, username=username, password=password)

        if user is not None:
            login(request, user)
            throttle.clear_failures(ip, username)
            record(
                action=AuditAction.LOGIN,
                actor=user,
                metadata={'ip': ip},
            )
            return redirect(next_url or 'dashboard')

        throttle.record_failure(ip, username)
        record(
            action=AuditAction.LOGIN_FAILED,
            actor=None,
            actor_username=username[:150],
            metadata={'ip': ip},
        )
        messages.error(request, 'Invalid username or password.')

    return render(request, 'accounts/login.html', {'next': next_url})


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
    owned_count = Document.objects.filter(
        owner=request.user, is_deleted=False
    ).count()
    shared_count = DocumentShare.objects.filter(
        user=request.user, document__is_deleted=False
    ).count()

    recent_owned = Document.objects.filter(
        owner=request.user, is_deleted=False
    )[:5]
    recent_shared = (
        DocumentShare.objects
        .filter(user=request.user, document__is_deleted=False)
        .select_related('document', 'document__owner')[:5]
    )

    return render(
        request,
        'accounts/dashboard.html',
        {
            'owned_count': owned_count,
            'shared_count': shared_count,
            'recent_owned': recent_owned,
            'recent_shared': recent_shared,
        },
    )
