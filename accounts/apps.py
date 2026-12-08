from django.apps import AppConfig


class AccountsConfig(AppConfig):
    name = 'accounts'

    def ready(self):
        # Register signal receivers (admin login throttling).
        from . import signals  # noqa: F401
