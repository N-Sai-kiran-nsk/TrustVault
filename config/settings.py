"""Django settings for the TrustVault project."""

import os
import sys
from pathlib import Path

import dj_database_url
from django.utils.csp import CSP
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / '.env')


def env_bool(name, default=False):
    return os.getenv(name, str(default)).strip().lower() in (
        '1', 'true', 'yes', 'on',
    )


def env_list(name):
    return [item.strip() for item in os.getenv(name, '').split(',') if item.strip()]


DEBUG = env_bool('DJANGO_DEBUG', True)

# Fail closed if DEBUG is accidentally left on for a Render deployment.
if os.getenv('RENDER', '').strip().lower() in ('1', 'true', 'yes') and DEBUG:
    raise RuntimeError('DJANGO_DEBUG must be False on Render.')

SECRET_KEY = os.getenv('DJANGO_SECRET_KEY')
if not SECRET_KEY:
    if DEBUG:
        SECRET_KEY = 'django-insecure-dev-only-change-me-in-production'
    else:
        raise RuntimeError(
            'DJANGO_SECRET_KEY must be set when DEBUG is disabled.'
        )

ALLOWED_HOSTS = env_list('DJANGO_ALLOWED_HOSTS')
if not ALLOWED_HOSTS and DEBUG:
    ALLOWED_HOSTS = ['localhost', '127.0.0.1', '[::1]']

RENDER_EXTERNAL_HOSTNAME = os.getenv('RENDER_EXTERNAL_HOSTNAME')
if RENDER_EXTERNAL_HOSTNAME:
    ALLOWED_HOSTS.append(RENDER_EXTERNAL_HOSTNAME)

CSRF_TRUSTED_ORIGINS = env_list('DJANGO_CSRF_TRUSTED_ORIGINS')
if RENDER_EXTERNAL_HOSTNAME:
    CSRF_TRUSTED_ORIGINS.append(f'https://{RENDER_EXTERNAL_HOSTNAME}')


INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',

    # TrustVault applications
    'accounts.apps.AccountsConfig',
    'documents',
    'audit',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.csp.ContentSecurityPolicyMiddleware',
    'config.middleware.SecurityHeadersMiddleware',
    'config.middleware.AdminLoginThrottleMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.template.context_processors.csp',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'


# Database ---------------------------------------------------------------
# A real, persistent database in every environment. Locally SQLite is fine;
# in production set DATABASE_URL (e.g. Supabase/Render PostgreSQL).
DATABASE_URL = os.getenv('DATABASE_URL')
if DATABASE_URL:
    DATABASES = {
        'default': dj_database_url.config(
            default=DATABASE_URL,
            conn_max_age=600,
            conn_health_checks=True,
        )
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
            'OPTIONS': {'timeout': 20},
        }
    }

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


# Cache ------------------------------------------------------------------
# Login/OTP throttling and the admin-login guard use Django's cache.  A
# process-local LocMem cache silently doubles the attempt budget when Gunicorn
# runs more than one worker.  Production therefore uses a filesystem cache
# shared by all workers on the instance.  For multi-instance deployments point
# CACHES at Redis/Memcached (the interface is unchanged).
if DEBUG or 'test' in sys.argv:
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    }
else:
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.filebased.FileBasedCache',
            'LOCATION': str(BASE_DIR / '.cache'),
            'TIMEOUT': 300,
        }
    }


AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]


LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True


# Static files -----------------------------------------------------------
STATIC_URL = 'static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STATICFILES_DIRS = (
    [BASE_DIR / 'static'] if (BASE_DIR / 'static').exists() else []
)

STORAGES = {
    'default': {
        'BACKEND': 'django.core.files.storage.FileSystemStorage',
    },
    'staticfiles': {
        'BACKEND': (
            # Manifest + compression is correct for production (Render runs
            # `collectstatic` during build), but it hard-fails with
            # `Missing staticfiles manifest entry` while running tests or any
            # DEBUG=True request where no manifest has been built yet.
            'whitenoise.storage.CompressedManifestStaticFilesStorage'
            if not DEBUG and 'test' not in sys.argv
            else 'django.contrib.staticfiles.storage.StaticFilesStorage'
        ),
    },
}

MEDIA_URL = 'media/'
MEDIA_ROOT = BASE_DIR / 'media'


# Email ------------------------------------------------------------------
# Console by default (prints reset links to server terminal).
# Set EMAIL_HOST + credentials and EMAIL_BACKEND=smtp (or leave unset) for real mail.
_email_backend = os.getenv('EMAIL_BACKEND', '').strip()
_backend_aliases = {
    'console': 'django.core.mail.backends.console.EmailBackend',
    'smtp': 'django.core.mail.backends.smtp.EmailBackend',
    'locmem': 'django.core.mail.backends.locmem.EmailBackend',
    'fallback': 'accounts.email_backends.FallbackEmailBackend',
    'brevo': 'accounts.email_backends.BrevoEmailBackend',
    'resend': 'accounts.email_backends.ResendEmailBackend',
}
BREVO_API_KEY = os.getenv('BREVO_API_KEY', '').strip()
RESEND_API_KEY = os.getenv('RESEND_API_KEY', '').strip()
EMAIL_HOST = os.getenv('EMAIL_HOST', '').strip()
EMAIL_PORT = int(os.getenv('EMAIL_PORT', '587'))
EMAIL_HOST_USER = os.getenv('EMAIL_HOST_USER', '').strip()
EMAIL_HOST_PASSWORD = os.getenv('EMAIL_HOST_PASSWORD', '').strip()
EMAIL_USE_TLS = env_bool('EMAIL_USE_TLS', True)
EMAIL_USE_SSL = env_bool('EMAIL_USE_SSL', False)
EMAIL_TIMEOUT = int(os.getenv('EMAIL_TIMEOUT', '15'))
DEFAULT_FROM_EMAIL = (
    os.getenv('DEFAULT_FROM_EMAIL', '').strip()
    or EMAIL_HOST_USER
    or 'TrustVault <no-reply@trustvault.local>'
)
SERVER_EMAIL = DEFAULT_FROM_EMAIL

if _email_backend:
    EMAIL_BACKEND = _backend_aliases.get(_email_backend.lower(), _email_backend)
elif BREVO_API_KEY:
    # HTTPS email API (works on hosts such as Render free tier that block SMTP ports).
    EMAIL_BACKEND = 'accounts.email_backends.BrevoEmailBackend'
elif RESEND_API_KEY:
    EMAIL_BACKEND = 'accounts.email_backends.ResendEmailBackend'
elif EMAIL_HOST:
    # SMTP configured but backend not named explicitly.
    EMAIL_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'
else:
    EMAIL_BACKEND = 'django.core.mail.backends.console.EmailBackend'

# Common misconfiguration guard: TLS and SSL are mutually exclusive.
if EMAIL_USE_TLS and EMAIL_USE_SSL:
    EMAIL_USE_SSL = False


# Authentication flow
AUTHENTICATION_BACKENDS = [
    'accounts.backends.EmailOrUsernameBackend',
    'django.contrib.auth.backends.ModelBackend',
]
LOGIN_URL = 'login'
LOGIN_REDIRECT_URL = 'dashboard'
LOGOUT_REDIRECT_URL = 'login'

# Login throttling (cache-backed; use a shared cache in multi-instance prod).
LOGIN_THROTTLE_WINDOW = int(os.getenv('LOGIN_THROTTLE_WINDOW', '300'))
LOGIN_THROTTLE_MAX_ATTEMPTS = int(
    os.getenv('LOGIN_THROTTLE_MAX_ATTEMPTS', '10')
)

# Client IP resolution behind the platform proxy.  On Render the request
# normally arrives through Cloudflare, which overwrites CF-Connecting-IP; the
# fallback keeps local development and direct requests safe.
CLIENT_IP_HEADER = os.getenv(
    'CLIENT_IP_HEADER',
    'CF-Connecting-IP' if RENDER_EXTERNAL_HOSTNAME else '',
).strip()
CLIENT_IP_TRUST_X_FORWARDED_FOR = env_bool(
    'CLIENT_IP_TRUST_X_FORWARDED_FOR', False
)

# Email auth / 2FA
REQUIRE_EMAIL_VERIFICATION = env_bool('REQUIRE_EMAIL_VERIFICATION', False)
REQUIRE_LOGIN_2FA = env_bool('REQUIRE_LOGIN_2FA', False)
EMAIL_OTP_RESEND_SECONDS = int(os.getenv('EMAIL_OTP_RESEND_SECONDS', '60'))
EMAIL_OTP_MAX_ATTEMPTS = int(os.getenv('EMAIL_OTP_MAX_ATTEMPTS', '5'))
EMAIL_VERIFY_TTL_MINUTES = int(os.getenv('EMAIL_VERIFY_TTL_MINUTES', '30'))
LOGIN_2FA_TTL_MINUTES = int(os.getenv('LOGIN_2FA_TTL_MINUTES', '10'))


# Upload limits (defence in depth; forms also enforce 10 MB)
DATA_UPLOAD_MAX_MEMORY_SIZE = 12 * 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = 12 * 1024 * 1024


# Security headers -------------------------------------------------------
CSRF_FAILURE_VIEW = 'config.views.csrf_failure'
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = 'same-origin'
SECURE_CROSS_ORIGIN_OPENER_POLICY = 'same-origin'
X_FRAME_OPTIONS = 'DENY'
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SAMESITE = 'Lax'
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')

# Django 6.1's built-in CSP middleware.  Scripts are restricted to same-origin
# files plus a per-response nonce (Django admin uses the nonce).  Inline styles
# remain permitted because the templates use utility style attributes; no
# inline event handlers are used anywhere in the application.
SECURE_CSP = {
    'default-src': [CSP.SELF],
    'base-uri': [CSP.SELF],
    'object-src': [CSP.NONE],
    'frame-ancestors': [CSP.NONE],
    'form-action': [CSP.SELF],
    'script-src': [CSP.SELF, CSP.NONCE],
    'style-src': [CSP.SELF, CSP.UNSAFE_INLINE],
    'img-src': [CSP.SELF, 'data:', 'blob:'],
    'font-src': [CSP.SELF],
    'connect-src': [CSP.SELF],
    'manifest-src': [CSP.SELF],
}
if not DEBUG:
    SECURE_CSP['upgrade-insecure-requests'] = True

# Keep the platform health check reachable even when SSL redirect is on.
SECURE_REDIRECT_EXEMPT = [r'^healthz/$']

if not DEBUG:
    SECURE_SSL_REDIRECT = env_bool('DJANGO_SECURE_SSL_REDIRECT', True)
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_HSTS_SECONDS = int(
        os.getenv('DJANGO_SECURE_HSTS_SECONDS', '31536000')
    )
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True


# Logging ----------------------------------------------------------------
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'simple': {
            'format': '{asctime} {levelname} {name} {message}',
            'style': '{',
        },
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'simple',
        },
    },
    'root': {
        'handlers': ['console'],
        'level': os.getenv('DJANGO_LOG_LEVEL', 'INFO'),
    },
}
