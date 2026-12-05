import threading

from django.db import connection, transaction
from django.utils import timezone

from .models import AuditAction, AuditLog, GENESIS_HASH

# Serialises chain growth inside a single process (SQLite has no row locks).
_chain_lock = threading.Lock()

# Arbitrary constant key used for a PostgreSQL advisory lock so that multiple
# worker processes append to the chain one at a time.
_ADVISORY_LOCK_KEY = 741852963


def _acquire_cross_process_lock():
    if connection.vendor == 'postgresql':
        with connection.cursor() as cursor:
            cursor.execute(
                'SELECT pg_advisory_xact_lock(%s)', [_ADVISORY_LOCK_KEY]
            )


def record(
    *,
    action,
    actor=None,
    document=None,
    target_user=None,
    actor_username=None,
    metadata=None,
):
    """Append exactly one tamper-evident entry to the audit chain."""
    if action not in AuditAction.values:
        raise ValueError(f'Unknown audit action: {action!r}')

    with transaction.atomic():
        _acquire_cross_process_lock()

        with _chain_lock:
            last = AuditLog.objects.order_by('-id').first()
            prev_hash = last.entry_hash if last else GENESIS_HASH

            entry = AuditLog(
                timestamp=timezone.now(),
                actor=actor,
                actor_username=(
                    actor_username
                    if actor_username is not None
                    else (getattr(actor, 'username', '') or '')
                ),
                action=action,
                document=document,
                document_title=getattr(document, 'title', '') or '',
                document_uuid=getattr(document, 'id', None),
                target_user=target_user,
                target_username=getattr(target_user, 'username', '') or '',
                metadata=metadata or {},
                prev_hash=prev_hash,
            )
            entry.save()
            return entry


def verify_chain():
    """Return ``(True, None)`` if the chain is intact, else ``(False, id)``.

    ``id`` is the first entry whose stored hash or link to the previous entry
    does not match a fresh recomputation.
    """
    expected_prev = GENESIS_HASH

    for entry in AuditLog.objects.order_by('id').iterator():
        if entry.prev_hash != expected_prev:
            return False, entry.id
        if entry.compute_hash() != entry.entry_hash:
            return False, entry.id
        expected_prev = entry.entry_hash

    return True, None
