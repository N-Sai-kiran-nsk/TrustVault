import uuid

from django.contrib.auth.models import User

from documents.models import Document, DocumentShare


def make_user(username, password='Passw0rd!123', **extra):
    return User.objects.create_user(
        username=username, password=password, **extra
    )


def make_document(
    owner,
    title='Confidential Plan',
    content_type='application/pdf',
    extension='.pdf',
):
    return Document.objects.create(
        owner=owner,
        title=title,
        original_filename=f'{title}{extension}',
        storage_path=f'test/{uuid.uuid4()}{extension}',
        content_type=content_type,
        file_size=128,
    )


def grant(document, user, permission=DocumentShare.Permission.VIEW):
    return DocumentShare.objects.create(
        document=document,
        user=user,
        permission=permission,
        shared_by=document.owner,
    )
