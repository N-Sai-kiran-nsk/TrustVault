from django.contrib.auth import views as auth_views
from django.urls import path, reverse_lazy
from django.views.decorators.cache import never_cache

from . import views
from .forms import AccessibleSetPasswordForm

urlpatterns = [
    path('register/', views.register_view, name='register'),
    path('verify-email/', views.verify_email_view, name='verify_email'),
    path('login/', views.login_view, name='login'),
    path('login/2fa/', views.login_2fa_view, name='login_2fa'),
    path('logout/', views.logout_view, name='logout'),
    path('dashboard/', views.dashboard_view, name='dashboard'),

    # Password reset hub
    path('password-reset/', views.password_reset_hub, name='password_reset'),
    path(
        'password-reset/email/',
        never_cache(views.SafePasswordResetView.as_view()),
        name='password_reset_email',
    ),
    path(
        'password-reset/email/done/',
        never_cache(
            auth_views.PasswordResetDoneView.as_view(
                template_name='accounts/password_reset_done.html',
            )
        ),
        name='password_reset_done',
    ),
    path(
        'reset/<uidb64>/<token>/',
        never_cache(
            auth_views.PasswordResetConfirmView.as_view(
                template_name='accounts/password_reset_confirm.html',
                form_class=AccessibleSetPasswordForm,
                success_url=reverse_lazy('password_reset_complete'),
            )
        ),
        name='password_reset_confirm',
    ),
    path(
        'reset/done/',
        never_cache(
            auth_views.PasswordResetCompleteView.as_view(
                template_name='accounts/password_reset_complete.html',
            )
        ),
        name='password_reset_complete',
    ),

    # OTP-based password reset
    path('password-reset/code/', views.password_reset_otp_request, name='password_reset_otp'),
    path('password-reset/code/confirm/', views.password_reset_otp_confirm, name='password_reset_otp_confirm'),

    # Peer / trusted-contact recovery
    path('password-reset/peer/', views.password_reset_peer_request, name='password_reset_peer'),
    path('password-reset/peer/status/', views.password_reset_peer_status, name='password_reset_peer_status'),
    path('password-reset/peer/<str:token>/', views.password_reset_peer_wait, name='password_reset_peer_wait'),
    path('password-reset/peer/<str:token>/confirm/', views.password_reset_peer_confirm, name='password_reset_peer_confirm'),

    # Trusted contacts management
    path('trusted-contacts/', views.trusted_contacts_view, name='trusted_contacts'),
    path('trusted-contacts/add/', views.trusted_contact_add, name='trusted_contact_add'),
    path('trusted-contacts/<int:contact_id>/remove/', views.trusted_contact_remove, name='trusted_contact_remove'),
    path('recovery-approvals/', views.recovery_approvals_view, name='recovery_approvals'),
    path('recovery-approvals/<str:token>/approve/', views.approve_recovery, name='approve_recovery'),
]
