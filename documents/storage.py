"""Thin wrapper around private Supabase object storage.

The bucket is private. Files are only ever fetched by the server after an
authorisation check, never handed out as permanent/public URLs.
"""

import logging

from .supabase_client import get_bucket_name, get_supabase

logger = logging.getLogger(__name__)


class StorageError(Exception):
    pass


def upload_bytes(path, data, content_type):
    try:
        get_supabase().storage.from_(get_bucket_name()).upload(
            path=path,
            file=data,
            file_options={
                'content-type': content_type,
                'upsert': 'false',
            },
        )
    except Exception as exc:  # pragma: no cover - provider specific
        logger.exception('Supabase upload failed for path %s', path)
        raise StorageError('Could not upload file to storage.') from exc


def download_bytes(path):
    try:
        response = (
            get_supabase().storage.from_(get_bucket_name()).download(path)
        )
    except Exception as exc:  # pragma: no cover - provider specific
        logger.exception('Supabase download failed for path %s', path)
        raise StorageError('Could not retrieve file from storage.') from exc

    if isinstance(response, (bytes, bytearray)):
        return bytes(response)

    # Newer supabase-py versions may return a response-like object.
    data = getattr(response, 'content', None)
    if data is not None:
        return data
    return bytes(response)


def delete_bytes(path):
    try:
        get_supabase().storage.from_(get_bucket_name()).remove([path])
    except Exception:  # pragma: no cover - best effort on delete
        logger.warning('Supabase delete failed for path %s', path, exc_info=True)
