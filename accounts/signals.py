"""Signal receivers for account security instrumentation."""

from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.dispatch import receiver

from config.net import client_ip


@receiver(user_logged_in)
def audit_admin_login(sender, request, user, **kwargs):
    """Record successful Django-admin sign-ins in the audit chain."""
    if request is None or request.path != '/admin/login/':
        return
    from audit.models import AuditAction
    from audit.services import record

    from . import throttle

    ip = client_ip(request)
    throttle.clear_failures(ip, 'admin', scope='admin')
    record(
        action=AuditAction.LOGIN,
        actor=user,
        metadata={'ip': ip, 'method': 'admin'},
    )


@receiver(user_login_failed)
def throttle_admin_login(sender, credentials, request=None, **kwargs):
    """Count failed Django-admin logins in the shared throttle bucket.

    The main login view records its own failures; this receiver only handles
    the admin login path so admin password guessing is rate-limited too.
    """
    if request is None or request.path != '/admin/login/':
        return
    from . import throttle

    username = (credentials.get('username') or '')[:150]
    throttle.record_failure(client_ip(request), 'admin', scope='admin')
