"""Small cache-backed throttle.

Each throttle purpose has its own namespace so a burst of failed OTP codes (or
password-reset guesses) cannot consume the login bucket for the same IP.  The
cache is shared by all Gunicorn workers in production (see ``CACHES``); for a
multi-instance deployment point it at Redis/Memcached so the counters are
global.
"""

import hashlib

from django.conf import settings
from django.core.cache import cache


def _window():
    return int(getattr(settings, 'LOGIN_THROTTLE_WINDOW', 300))


def _limit():
    return int(getattr(settings, 'LOGIN_THROTTLE_MAX_ATTEMPTS', 10))


def _keys(ip, username, scope='login'):
    prefix = f'trustvault:{scope}'
    # Hash the identifier so arbitrary username characters cannot create
    # over-long or invalid cache keys (filesystem/memcached backends).
    ident = hashlib.sha256(
        (username or '').strip().lower().encode('utf-8')
    ).hexdigest()
    return (f'{prefix}:ip:{ip}', f'{prefix}:user:{ident}')


def _bump(key):
    if cache.add(key, 1, _window()):
        return
    try:
        cache.incr(key)
    except ValueError:
        cache.set(key, 1, _window())


def is_locked(ip, username, *, scope='login'):
    return any(
        (cache.get(key) or 0) >= _limit()
        for key in _keys(ip, username, scope)
    )


def record_failure(ip, username, *, scope='login'):
    for key in _keys(ip, username, scope):
        _bump(key)


def clear_failures(ip, username, *, scope='login'):
    cache.delete_many(_keys(ip, username, scope))
