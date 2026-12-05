import uuid

from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import render
from django.views.decorators.cache import never_cache

from documents.models import Document

from .models import AuditAction, AuditLog
from .services import verify_chain


@never_cache
@login_required
def audit_logs(request):
    entries = (
        AuditLog.objects
        .select_related('actor', 'document', 'target_user')
    )

    # Owners see the trail for documents they own (plus their own non-document
    # actions such as logins). Administrators see everything.
    if not (request.user.is_staff or request.user.is_superuser):
        owned_document_ids = Document.objects.filter(
            owner=request.user
        ).values_list('id', flat=True)
        entries = entries.filter(
            Q(document_id__in=owned_document_ids)
            | Q(document__isnull=True, actor=request.user)
        )

    action = request.GET.get('action', '').strip()
    if action in AuditAction.values:
        entries = entries.filter(action=action)

    document_id = request.GET.get('document', '').strip()
    if document_id:
        try:
            entries = entries.filter(document_id=uuid.UUID(document_id))
        except (ValueError, AttributeError):
            entries = entries.none()

    chain_ok, broken_at = verify_chain()

    paginator = Paginator(entries.order_by('-id'), 25)
    page = paginator.get_page(request.GET.get('page'))

    return render(
        request,
        'audit/logs.html',
        {
            'page': page,
            'actions': AuditAction.choices,
            'selected_action': action,
            'selected_document': document_id,
            'chain_ok': chain_ok,
            'broken_at': broken_at,
            'total': paginator.count,
        },
    )
