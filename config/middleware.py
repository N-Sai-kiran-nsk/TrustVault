"""Cross-cutting HTTP security and error-response middleware.

Django already adds HSTS, frame protection, nosniff, and referrer policy.  This
module adds the remaining browser-hardening headers, brands empty 405
responses, attaches a Retry-After hint to throttled responses, and protects the
Django admin login from unlimited password guessing.
"""

from django.conf import settings
from django.http import HttpResponse
from django.template.loader import render_to_string
from django.utils.cache import add_never_cache_headers

from config.net import client_ip


class SecurityHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)

        extra_headers = {
            'Permissions-Policy': (
                'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
            ),
            'Cross-Origin-Resource-Policy': 'same-origin',
            'X-Permitted-Cross-Domain-Policies': 'none',
        }
        for name, value in extra_headers.items():
            if name not in response:
                response[name] = value

        # Do not advertise the application server in responses.
        if 'X-Render-Origin-Server' in response:
            del response['X-Render-Origin-Server']

        # ``require_POST`` returns an empty, unbranded 405.  Replace only those
        # empty responses so a view that rendered its own 405 keeps its body.
        if response.status_code == 405 and not getattr(response, 'content', b''):
            response.content = render_to_string('405.html', request=request)
            response['Content-Type'] = 'text/html; charset=utf-8'
            add_never_cache_headers(response)

        if response.status_code == 429 and 'Retry-After' not in response:
            response['Retry-After'] = str(
                getattr(settings, 'LOGIN_THROTTLE_WINDOW', 300)
            )

        return response


class AdminLoginThrottleMiddleware:
    """Throttle POSTs to the Django admin login using the shared throttle."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.method == 'POST' and request.path == '/admin/login/':
            from accounts import throttle

            ip = client_ip(request)
            if throttle.is_locked(ip, 'admin', scope='admin'):
                response = HttpResponse(
                    render_to_string('429.html', request=request),
                    status=429,
                    content_type='text/html; charset=utf-8',
                )
                response['Retry-After'] = str(
                    getattr(settings, 'LOGIN_THROTTLE_WINDOW', 300)
                )
                add_never_cache_headers(response)
                return response
        return self.get_response(request)
