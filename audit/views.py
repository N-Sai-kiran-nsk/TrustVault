import csv
import uuid

from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import HttpResponse
from django.shortcuts import render
from django.views.decorators.cache import never_cache

from documents.models import Document

from .models import AuditAction, AuditLog
from .services import verify_chain


def _csv_safe(value):
    text = '' if value is None else str(value)
    # Neutralise spreadsheet formulas even when they are preceded by
    # whitespace/control characters (a common bypass of naive checks).
    candidate = text.lstrip()
    while candidate and (ord(candidate[0]) < 32 or ord(candidate[0]) == 127):
        candidate = candidate[1:]
    if candidate.startswith(('=', '+', '-', '@')):
        return "'" + text
    return text


def _scoped_entries(request):
    entries = AuditLog.objects.select_related('actor', 'document', 'target_user')
    if not (request.user.is_staff or request.user.is_superuser):
        owned_document_ids = Document.objects.filter(owner=request.user).values_list('id', flat=True)
        entries = entries.filter(
            Q(document_id__in=owned_document_ids)
            | Q(document__isnull=True, actor=request.user)
            | Q(document__isnull=True, target_user=request.user)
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
    query = request.GET.get('q', '').strip()[:150]
    if query:
        entries = entries.filter(
            Q(actor_username__icontains=query)
            | Q(document_title__icontains=query)
            | Q(target_username__icontains=query)
        )
    return entries, action, document_id, query


@never_cache
@login_required
def audit_logs(request):
    entries, action, document_id, query = _scoped_entries(request)
    if request.GET.get('export') == 'csv':
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="trustvault-audit.csv"'
        writer = csv.writer(response)
        writer.writerow(['timestamp', 'action', 'actor', 'document', 'target', 'ip', 'metadata'])
        for e in entries.order_by('-id').iterator():
            ip = (e.metadata or {}).get('ip', '')
            writer.writerow([
                _csv_safe(e.timestamp.isoformat() if e.timestamp else ''),
                _csv_safe(e.get_action_display()),
                _csv_safe(e.actor_username),
                _csv_safe(e.document_title),
                _csv_safe(e.target_username),
                _csv_safe(ip),
                _csv_safe(e.metadata),
            ])
        return response

    # Verifying the full hash chain scans every audit row. Cache the result
    # briefly so normal page loads stay fast; force recheck with ?verify=1.
    force_verify = request.GET.get('verify') == '1'
    cache_key = 'trustvault:audit-chain:v1'
    cached = None if force_verify else cache.get(cache_key)
    if cached is None:
        chain_ok, broken_at = verify_chain()
        cache.set(cache_key, (chain_ok, broken_at), 300)
    else:
        chain_ok, broken_at = cached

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
            'query': query,
            'chain_ok': chain_ok,
            'broken_at': broken_at,
            'total': paginator.count,
        },
    )
