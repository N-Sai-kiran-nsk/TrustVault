from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render

from audit.models import AuditAction
from audit.services import record
from documents.models import Document, DocumentShare

from .forms import RegistrationForm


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

    if request.method == 'POST':
        username = request.POST.get('username', '')
        password = request.POST.get('password', '')

        user = authenticate(request, username=username, password=password)

        if user is not None:
            login(request, user)
            record(
                action=AuditAction.LOGIN,
                actor=user,
                metadata={'ip': request.META.get('REMOTE_ADDR', '')},
            )
            return redirect('dashboard')

        record(
            action=AuditAction.LOGIN_FAILED,
            actor=None,
            actor_username=username[:150],
            metadata={'ip': request.META.get('REMOTE_ADDR', '')},
        )
        messages.error(request, 'Invalid username or password.')

    return render(request, 'accounts/login.html')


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
