import os
import threading
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / '.env')

_client = None
_client_lock = threading.Lock()


def get_bucket_name():
    return os.getenv('SUPABASE_BUCKET_NAME', 'trustvault-documents')


def _env_int(name, default):
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def get_supabase():
    """Create the Supabase client lazily.

    Lazy creation keeps imports cheap and lets the test-suite run without live
    Supabase credentials (storage calls are patched in tests).
    """
    global _client

    if _client is None:
        with _client_lock:
            if _client is None:
                url = os.getenv('SUPABASE_URL')
                key = os.getenv('SUPABASE_SECRET_KEY')

                if not url or not key:
                    raise RuntimeError(
                        'Supabase credentials are missing. Set SUPABASE_URL and '
                        'SUPABASE_SECRET_KEY in the environment.'
                    )

                from supabase import ClientOptions, create_client

                options = ClientOptions(
                    postgrest_client_timeout=_env_int('SUPABASE_POSTGREST_TIMEOUT', 20),
                    storage_client_timeout=_env_int('SUPABASE_STORAGE_TIMEOUT', 20),
                    function_client_timeout=_env_int('SUPABASE_FUNCTION_TIMEOUT', 10),
                )
                _client = create_client(url, key, options=options)

    return _client
