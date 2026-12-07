"""Central server-side authorisation rules for TrustVault.

Every document access must go through these helpers. Nothing in the templates
or JavaScript is trusted to make an access decision.
"""

from .models import DocumentShare


def is_admin(user):
    return bool(
        user
        and user.is_authenticated
        and (user.is_staff or user.is_superuser)
    )


def effective_permission(user, document):
    """Return ``'download'``, ``'view'`` or ``None`` for this user/document.

    Owners and administrators implicitly have full (download) access.
    A soft-deleted document grants nobody access, not even its owner.
    """
    if not user or not user.is_authenticated or document is None:
        return None

    if document.is_deleted:
        return None

    if is_admin(user) or document.owner_id == user.pk:
        return DocumentShare.Permission.DOWNLOAD

    from django.utils import timezone
    share = (
        DocumentShare.objects
        .filter(document=document, user=user)
        .only('permission', 'expires_at')
        .first()
    )
    if not share:
        return None
    if share.expires_at and share.expires_at <= timezone.now():
        return None
    return share.permission


def can_view(user, document):
    return effective_permission(user, document) in (
        DocumentShare.Permission.VIEW,
        DocumentShare.Permission.DOWNLOAD,
    )


def can_download(user, document):
    return effective_permission(user, document) == (
        DocumentShare.Permission.DOWNLOAD
    )


def can_manage(user, document):
    """Only the owner or an administrator may share, revoke or delete."""
    if not user or not user.is_authenticated or document is None:
        return False
    if document.is_deleted and not is_admin(user):
        return False
    return is_admin(user) or document.owner_id == user.pk
