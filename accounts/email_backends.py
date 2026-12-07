"""Email backend that tries SMTP first, then falls back to console.

Useful for local/dev environments where SMTP may not be configured yet.
"""

import logging

from django.conf import settings
from django.core.mail.backends.base import BaseEmailBackend
from django.core.mail.backends.console import EmailBackend as ConsoleBackend
from django.core.mail.backends.smtp import EmailBackend as SMTPBackend

logger = logging.getLogger(__name__)


class FallbackEmailBackend(BaseEmailBackend):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.smtp = SMTPBackend(*args, **kwargs)
        self.console = ConsoleBackend(*args, **kwargs)

    def open(self):
        return self.smtp.open()

    def close(self):
        try:
            self.smtp.close()
        finally:
            self.console.close()

    def send_messages(self, email_messages):
        if not email_messages:
            return 0
        host = getattr(settings, 'EMAIL_HOST', '')
        if host:
            try:
                sent = self.smtp.send_messages(email_messages)
                logger.info('Password/reset email sent via SMTP host=%s count=%s', host, sent)
                return sent
            except Exception:
                logger.exception('SMTP send failed; falling back to console output')
        else:
            logger.warning('EMAIL_HOST not set; printing email to console')
        return self.console.send_messages(email_messages)
