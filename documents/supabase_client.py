import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / '.env')

_client = None


def get_bucket_name():
    return os.getenv('SUPABASE_BUCKET_NAME', 'trustvault-documents')


def get_supabase():
    """Create the Supabase client lazily.

    Lazy creation keeps imports cheap and lets the test-suite run without live
    Supabase credentials (storage calls are patched in tests).
    """
    global _client

    if _client is None:
        url = os.getenv('SUPABASE_URL')
        key = os.getenv('SUPABASE_SECRET_KEY')

        if not url or not key:
            raise RuntimeError(
                'Supabase credentials are missing. Set SUPABASE_URL and '
                'SUPABASE_SECRET_KEY in the environment.'
            )

        from supabase import create_client

        _client = create_client(url, key)

    return _client
