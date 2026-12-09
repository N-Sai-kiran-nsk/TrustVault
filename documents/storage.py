"""Thin wrapper around private Supabase object storage.

The bucket is private. Files are only ever fetched by the server after an
authorisation check, never handed out as permanent/public URLs.
"""

import hashlib
import logging

from django.core.cache import cache

from .supabase_client import get_bucket_name, get_supabase

logger = logging.getLogger(__name__)

_DOWNLOAD_CACHE_SECONDS = 120


class StorageError(Exception):
    pass


def _cache_key(path):
    digest = hashlib.sha256((path or '').encode('utf-8')).hexdigest()
    return f'trustvault:storage:{digest}'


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
    key = _cache_key(path)
    cached = cache.get(key)
    if isinstance(cached, (bytes, bytearray)):
        return bytes(cached)

    try:
        response = (
            get_supabase().storage.from_(get_bucket_name()).download(path)
        )
    except Exception as exc:  # pragma: no cover - provider specific
        logger.exception('Supabase download failed for path %s', path)
        raise StorageError('Could not retrieve file from storage.') from exc

    if isinstance(response, (bytes, bytearray)):
        data = bytes(response)
    else:
        # Newer supabase-py versions may return a response-like object.
        content = getattr(response, 'content', None)
        data = content if content is not None else bytes(response)

    try:
        cache.set(key, data, _DOWNLOAD_CACHE_SECONDS)
    except Exception:  # pragma: no cover - cache backend failure should not break reads
        logger.warning('Could not cache downloaded file for path %s', path, exc_info=True)
    return data


def delete_bytes(path):
    try:
        get_supabase().storage.from_(get_bucket_name()).remove([path])
    except Exception:  # pragma: no cover - best effort on delete
        logger.warning('Supabase delete failed for path %s', path, exc_info=True)
    finally:
        try:
            cache.delete(_cache_key(path))
        except Exception:
            logger.debug('Could not clear storage cache for path %s', path, exc_info=True)
