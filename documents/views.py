import uuid

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Q
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.http import content_disposition_header
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from audit.models import AuditAction
from audit.services import record
from config.net import client_ip

from . import preview, storage
from .forms import MAX_UPLOAD_SIZE, DocumentUploadForm, ShareForm
from .models import Document, DocumentShare
from .permissions import (
    can_download,
    can_manage,
    can_view,
    effective_permission,
)


def _get_active_document(document_id):
    return get_object_or_404(
        Document.objects.select_related('owner'),
        pk=document_id,
        is_deleted=False,
    )


def _log_denied(request, document, path):
    record(
        action=AuditAction.ACCESS_DENIED,
        actor=request.user,
        document=document,
        metadata={
            'path': path,
            'method': request.method,
            'ip': client_ip(request),
        },
    )


def _streamed_response(request, document, disposition):
    try:
        data = storage.download_bytes(document.storage_path)
    except storage.StorageError:
        return HttpResponse(
            'The stored file could not be retrieved. Please try again.',
            status=502,
            content_type='text/plain',
        )

    response = HttpResponse(data, content_type=document.content_type)
    response['Content-Disposition'] = content_disposition_header(
        disposition == 'attachment', document.original_filename
    )
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'private, no-store'
    response['Pragma'] = 'no-cache'
    response['Expires'] = '0'
    return response


def _image_preview_response(request, document):
    try:
        data = storage.download_bytes(document.storage_path)
    except storage.StorageError:
        return HttpResponse(
            'The stored file could not be retrieved. Please try again.',
            status=502,
            content_type='text/plain',
        )

    try:
        png = preview.render_image_png(
            data, watermark=f'{request.user.username} - TrustVault'
        )
    except preview.PreviewError:
        return HttpResponse(
            'The image could not be previewed.',
            status=502,
            content_type='text/plain',
        )

    response = HttpResponse(png, content_type='image/png')
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'private, no-store'
    response['Pragma'] = 'no-cache'
    response['Expires'] = '0'
    return response


def _text_preview_response(request, document):
    try:
        data = storage.download_bytes(document.storage_path)
    except storage.StorageError:
        return HttpResponse(
            'The stored file could not be retrieved. Please try again.',
            status=502,
            content_type='text/plain',
        )

    text = data.decode('utf-8', errors='replace')
    max_chars = 200_000
    truncated = len(text) > max_chars
    if truncated:
        text = text[:max_chars]

    response = render(
        request,
        'documents/text_preview.html',
        {
            'document': document,
            'text': text,
            'truncated': truncated,
        },
    )
    response['Pragma'] = 'no-cache'
    response['Expires'] = '0'
    return response


def _pdf_preview_response(request, document):
    try:
        data = storage.download_bytes(document.storage_path)
    except storage.StorageError:
        return HttpResponse(
            'The stored file could not be retrieved. Please try again.',
            status=502,
            content_type='text/plain',
        )

    try:
        total = preview.page_count(data)
    except preview.PreviewError:
        return HttpResponse(
            'The PDF could not be previewed.',
            status=502,
            content_type='text/plain',
        )

    if total < 1:
        return HttpResponse(
            'The PDF has no pages.',
            status=502,
            content_type='text/plain',
        )

    try:
        page = int(request.GET.get('page', '1'))
    except (TypeError, ValueError):
        page = 1
    page = min(max(page, 1), total)

    response = render(
        request,
        'documents/preview.html',
        {
            'document': document,
            'page': page,
            'page_count': total,
            'watermark': request.user.username,
        },
    )
    response['Pragma'] = 'no-cache'
    response['Expires'] = '0'
    return response


@never_cache
@login_required
def my_documents(request):
    query = request.GET.get('q', '').strip()[:150]
    documents = (
        Document.objects
        .filter(owner=request.user, is_deleted=False)
        .annotate(share_count=Count('shares', distinct=True))
        .order_by('-uploaded_at')
    )
    if query:
        documents = documents.filter(
            Q(title__icontains=query) | Q(original_filename__icontains=query)
        )

    paginator = Paginator(documents, 20)
    page_obj = paginator.get_page(request.GET.get('page'))
    return render(
        request,
        'documents/my_documents.html',
        {'page_obj': page_obj, 'query': query},
    )


@never_cache
@login_required
def shared_documents(request):
    query = request.GET.get('q', '').strip()[:150]
    now = timezone.now()
    shares = (
        DocumentShare.objects
        .filter(user=request.user, document__is_deleted=False)
        .filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now))
        .select_related('document', 'document__owner', 'shared_by')
    )
    if query:
        shares = shares.filter(
            Q(document__title__icontains=query)
            | Q(document__original_filename__icontains=query)
            | Q(document__owner__username__icontains=query)
        )

    paginator = Paginator(shares, 20)
    page_obj = paginator.get_page(request.GET.get('page'))
    return render(
        request,
        'documents/shared_documents.html',
        {'page_obj': page_obj, 'query': query},
    )


@login_required
def upload_document(request):
    if request.method == 'POST':
        form = DocumentUploadForm(request.POST, request.FILES)

        if form.is_valid():
            uploaded_file = form.cleaned_data['file']
            extension = form.cleaned_data['extension']
            content_type = form.cleaned_data['detected_content_type']

            storage_path = (
                f'users/{request.user.id}/{uuid.uuid4()}{extension}'
            )
            file_bytes = uploaded_file.read()
            if not file_bytes or len(file_bytes) > MAX_UPLOAD_SIZE:
                messages.error(
                    request,
                    'Invalid file size. Files must be non-empty and at most 10 MB.',
                )
                return render(request, 'documents/upload.html', {'form': form}, status=400)

            try:
                storage.upload_bytes(
                    storage_path, file_bytes, content_type
                )
            except storage.StorageError:
                messages.error(
                    request,
                    'Document upload failed while storing the file. '
                    'Please try again.',
                )
            else:
                document = form.save(commit=False)
                document.owner = request.user
                document.original_filename = uploaded_file.name
                document.storage_path = storage_path
                document.content_type = content_type
                document.file_size = uploaded_file.size

                try:
                    with transaction.atomic():
                        document.save()
                        record(
                            action=AuditAction.UPLOAD,
                            actor=request.user,
                            document=document,
                            metadata={
                                'filename': document.original_filename,
                                'size': document.file_size,
                                'content_type': document.content_type,
                            },
                        )
                except Exception:
                    # Do not leave an orphaned object in private storage when
                    # the database/audit write fails.
                    storage.delete_bytes(storage_path)
                    raise

                messages.success(
                    request, 'Your document was uploaded successfully.'
                )
                return redirect(
                    'document_detail', document_id=document.id
                )
    else:
        form = DocumentUploadForm()

    return render(request, 'documents/upload.html', {'form': form})


@never_cache
@login_required
def document_detail(request, document_id):
    document = _get_active_document(document_id)
    permission = effective_permission(request.user, document)

    if permission is None:
        _log_denied(request, document, 'detail')
        raise Http404

    manage = can_manage(request.user, document)
    share_form = None
    if manage:
        pending_share = request.session.pop(
            f'share_form_data_{document.id}', None
        )
        if pending_share is not None:
            share_form = ShareForm(pending_share.get('data', {}))
            share_form.is_valid()
            if pending_share.get('self_share'):
                share_form.add_error(
                    'username',
                    'The owner already has full access to this document.',
                )
        else:
            share_form = ShareForm()

    return render(
        request,
        'documents/detail.html',
        {
            'document': document,
            'permission': permission,
            'can_manage': manage,
            'can_download': can_download(request.user, document),
            'shares': (
                document.shares.select_related('user', 'shared_by')
                if manage else None
            ),
            'share_form': share_form,
        },
    )


@never_cache
@login_required
def view_document(request, document_id):
    document = _get_active_document(document_id)

    if not can_view(request.user, document):
        _log_denied(request, document, 'view')
        raise Http404

    if can_download(request.user, document):
        response = _streamed_response(request, document, 'inline')
    elif document.content_type == 'application/pdf':
        response = _pdf_preview_response(request, document)
    elif document.content_type in ('image/png', 'image/jpeg'):
        response = _image_preview_response(request, document)
    elif document.content_type == 'text/plain':
        response = _text_preview_response(request, document)
    else:
        raise Http404

    if response.status_code == 200:
        record(
            action=AuditAction.VIEW,
            actor=request.user,
            document=document,
            metadata={'ip': client_ip(request)},
        )
    return response


@never_cache
@login_required
def preview_page(request, document_id, page_number):
    document = _get_active_document(document_id)

    if not can_view(request.user, document):
        _log_denied(request, document, 'preview')
        raise Http404

    if document.content_type != 'application/pdf':
        raise Http404

    try:
        data = storage.download_bytes(document.storage_path)
    except storage.StorageError:
        return HttpResponse(
            'The stored file could not be retrieved. Please try again.',
            status=502,
            content_type='text/plain',
        )

    try:
        png = preview.render_page_png(
            data,
            page_number - 1,
            watermark=f'{request.user.username} - TrustVault',
        )
    except preview.PreviewError:
        raise Http404

    response = HttpResponse(png, content_type='image/png')
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'private, no-store'
    response['Pragma'] = 'no-cache'
    response['Expires'] = '0'
    return response


@never_cache
@login_required
def download_document(request, document_id):
    document = _get_active_document(document_id)

    if not can_download(request.user, document):
        _log_denied(request, document, 'download')
        raise Http404

    response = _streamed_response(request, document, 'attachment')
    if response.status_code == 200:
        record(
            action=AuditAction.DOWNLOAD,
            actor=request.user,
            document=document,
            metadata={'ip': client_ip(request)},
        )
    return response


@login_required
@require_POST
def share_document(request, document_id):
    document = _get_active_document(document_id)

    if not can_manage(request.user, document):
        _log_denied(request, document, 'share')
        raise Http404

    form = ShareForm(request.POST)
    if not form.is_valid():
        request.session[f'share_form_data_{document.id}'] = {
            'data': {
                'username': request.POST.get('username', ''),
                'permission': request.POST.get('permission', DocumentShare.Permission.VIEW),
                'expires_in': request.POST.get('expires_in', ''),
            },
        }
        first_error = next(
            (errs[0] for errs in form.errors.values() if errs),
            'Check the sharing details.',
        )
        messages.error(request, f'Could not share: {first_error}')
        return redirect('document_detail', document_id=document.id)

    target_user = form.target_user
    permission = form.cleaned_data['permission']

    if target_user.pk == document.owner_id:
        request.session[f'share_form_data_{document.id}'] = {
            'data': {
                'username': request.POST.get('username', ''),
                'permission': permission,
                'expires_in': request.POST.get('expires_in', ''),
            },
            'self_share': True,
        }
        messages.error(
            request, 'The owner already has full access to this document.'
        )
        return redirect('document_detail', document_id=document.id)

    with transaction.atomic():
        expires_at = form.expiry_datetime()
        _, created = DocumentShare.objects.update_or_create(
            document=document,
            user=target_user,
            defaults={
                'permission': permission,
                'shared_by': request.user,
                'expires_at': expires_at,
            },
        )

        record(
            action=AuditAction.SHARE,
            actor=request.user,
            document=document,
            target_user=target_user,
            metadata={
                'permission': permission,
                'created': created,
                'expires_at': expires_at.isoformat() if expires_at else None,
            },
        )

    messages.success(
        request,
        f'{target_user.username} now has {permission} access.',
    )
    return redirect('document_detail', document_id=document.id)


@login_required
@require_POST
def revoke_document(request, document_id):
    document = _get_active_document(document_id)

    if not can_manage(request.user, document):
        _log_denied(request, document, 'revoke')
        raise Http404

    try:
        user_id = int(request.POST.get('user_id', ''))
    except (TypeError, ValueError):
        messages.error(request, 'Invalid user selected.')
        return redirect('document_detail', document_id=document.id)

    share = (
        DocumentShare.objects
        .filter(document=document, user_id=user_id)
        .select_related('user')
        .first()
    )

    if share is None:
        messages.error(request, 'That user does not have access.')
        return redirect('document_detail', document_id=document.id)

    target_user = share.user
    previous_permission = share.permission

    with transaction.atomic():
        share.delete()
        record(
            action=AuditAction.REVOKE,
            actor=request.user,
            document=document,
            target_user=target_user,
            metadata={'previous_permission': previous_permission},
        )

    messages.success(
        request, f'Access for {target_user.username} has been revoked.'
    )
    return redirect('document_detail', document_id=document.id)


@login_required
@require_POST
def delete_document(request, document_id):
    document = _get_active_document(document_id)

    if not can_manage(request.user, document):
        _log_denied(request, document, 'delete')
        raise Http404

    with transaction.atomic():
        document.shares.all().delete()
        document.is_deleted = True
        document.deleted_at = timezone.now()
        document.save(
            update_fields=['is_deleted', 'deleted_at', 'updated_at']
        )

        record(
            action=AuditAction.DELETE,
            actor=request.user,
            document=document,
            metadata={'filename': document.original_filename},
        )

    # Best effort, after the database commit: the document is already
    # unreachable, so a storage hiccup cannot leave a live row pointing at a
    # missing object.
    storage.delete_bytes(document.storage_path)

    messages.success(request, 'Document deleted.')
    return redirect('my_documents')
