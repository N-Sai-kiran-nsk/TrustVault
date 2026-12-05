"""Small cache-backed login throttle.

This is intentionally lightweight: it slows online password guessing without
adding another database table. For a multi-instance deployment, point Django's
cache at a shared backend (Redis/Memcached) so the counters are global.
"""

from django.conf import settings
from django.core.cache import cache


def _window():
    return int(getattr(settings, 'LOGIN_THROTTLE_WINDOW', 300))


def _limit():
    return int(getattr(settings, 'LOGIN_THROTTLE_MAX_ATTEMPTS', 10))


def _keys(ip, username):
    return (
        f'trustvault:login:ip:{ip}',
        f'trustvault:login:user:{(username or "").lower()}',
    )


def _bump(key):
    if cache.add(key, 1, _window()):
        return
    try:
        cache.incr(key)
    except ValueError:
        cache.set(key, 1, _window())


def is_locked(ip, username):
    return any(
        (cache.get(key) or 0) >= _limit()
        for key in _keys(ip, username)
    )


def record_failure(ip, username):
    for key in _keys(ip, username):
        _bump(key)


def clear_failures(ip, username):
    cache.delete_many(_keys(ip, username))
