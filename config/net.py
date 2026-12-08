"""Network helpers shared by the application.

The app is deployed behind a reverse proxy (Render/Cloudflare).  Using only
``REMOTE_ADDR`` there gives every request the same proxy address, which turns
the IP throttle bucket into a global lockout and makes audit IPs useless.
``client_ip`` resolves the original client address using an explicitly
configured header, validates it, and otherwise falls back to ``REMOTE_ADDR``.
"""

import ipaddress

from django.conf import settings


def _valid_ip(value):
    try:
        return str(ipaddress.ip_address((value or '').strip()))
    except ValueError:
        return None


def client_ip(request):
    """Return the best available client IP for throttling and audit records."""
    header = (getattr(settings, 'CLIENT_IP_HEADER', '') or '').strip()
    if header:
        meta_key = f'HTTP_{header.upper().replace("-", "_")}'
        candidate = _valid_ip((request.META.get(meta_key) or '').split(',')[0])
        if candidate:
            return candidate

    if getattr(settings, 'CLIENT_IP_TRUST_X_FORWARDED_FOR', False):
        candidate = _valid_ip(
            (request.META.get('HTTP_X_FORWARDED_FOR') or '').split(',')[0]
        )
        if candidate:
            return candidate

    return _valid_ip(request.META.get('REMOTE_ADDR')) or 'unknown'
