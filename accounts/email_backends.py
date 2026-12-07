"""Email backends for TrustVault.

Includes:
- ``FallbackEmailBackend``: tries SMTP then falls back to console (local dev).
- ``BrevoEmailBackend``: sends via Brevo HTTP v3 API over port 443 (works on hosts
  that block outbound SMTP ports 25/465/587, such as Render free tier).
- ``ResendEmailBackend``: sends via Resend HTTP API over port 443.
"""

from email.utils import parseaddr
import json
import logging
import urllib.error
import urllib.request

from django.conf import settings
from django.core.mail.backends.base import BaseEmailBackend
from django.core.mail.backends.console import EmailBackend as ConsoleBackend
from django.core.mail.backends.smtp import EmailBackend as SMTPBackend

logger = logging.getLogger(__name__)


def _parse_sender(from_email):
    name, addr = parseaddr(from_email or '')
    if not addr:
        addr = (from_email or '').strip()
    return name.strip(), addr.strip()


def _parse_recipients(addrs):
    parsed = []
    for raw in addrs or []:
        name, addr = parseaddr(raw)
        email = (addr or raw).strip()
        if not email:
            continue
        item = {'email': email}
        if name.strip():
            item['name'] = name.strip()
        parsed.append(item)
    return parsed


def _html_body(message):
    for content, mimetype in getattr(message, 'alternatives', []) or []:
        if mimetype == 'text/html':
            return content
    return None


class _HTTPSApiEmailBackend(BaseEmailBackend):
    """Shared helper for HTTPS REST email providers."""

    provider_name = 'http-email'
    api_url = ''

    def _get_api_key(self):
        raise NotImplementedError

    def _build_headers(self, api_key):
        raise NotImplementedError

    def _build_payload(self, message):
        raise NotImplementedError

    def send_messages(self, email_messages):
        if not email_messages:
            return 0
        api_key = self._get_api_key()
        if not api_key:
            if self.fail_silently:
                return 0
            raise RuntimeError(f'{self.provider_name} API key is not configured.')

        timeout = int(getattr(settings, 'EMAIL_TIMEOUT', 15) or 15)
        sent = 0
        for message in email_messages:
            if not (message.to or message.cc or message.bcc):
                continue
            payload = self._build_payload(message)
            req = urllib.request.Request(
                self.api_url,
                data=json.dumps(payload).encode('utf-8'),
                headers=self._build_headers(api_key),
                method='POST',
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    if 200 <= resp.status < 300:
                        sent += 1
                    elif not self.fail_silently:
                        raise RuntimeError(
                            f'{self.provider_name} returned HTTP {resp.status}'
                        )
            except urllib.error.HTTPError as exc:
                detail = exc.read(500).decode('utf-8', errors='replace')
                logger.error(
                    '%s delivery failed status=%s detail=%s',
                    self.provider_name, exc.code, detail,
                )
                if not self.fail_silently:
                    raise RuntimeError(
                        f'{self.provider_name} HTTP {exc.code}: {detail}'
                    ) from exc
            except Exception:
                logger.exception('%s delivery failed', self.provider_name)
                if not self.fail_silently:
                    raise
        return sent


class BrevoEmailBackend(_HTTPSApiEmailBackend):
    """Send emails via Brevo REST API (https://api.brevo.com/v3/smtp/email)."""

    provider_name = 'Brevo'
    api_url = 'https://api.brevo.com/v3/smtp/email'

    def _get_api_key(self):
        return (getattr(settings, 'BREVO_API_KEY', '') or '').strip()

    def _build_headers(self, api_key):
        return {
            'api-key': api_key,
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'User-Agent': 'TrustVault/1.0',
        }

    def _build_payload(self, message):
        sender_name, sender_email = _parse_sender(
            message.from_email or getattr(settings, 'DEFAULT_FROM_EMAIL', '')
        )
        sender = {'email': sender_email}
        if sender_name:
            sender['name'] = sender_name

        payload = {
            'sender': sender,
            'to': _parse_recipients(message.to),
            'subject': message.subject,
            'textContent': message.body or '',
        }
        if message.cc:
            payload['cc'] = _parse_recipients(message.cc)
        if message.bcc:
            payload['bcc'] = _parse_recipients(message.bcc)
        html = _html_body(message)
        if html:
            payload['htmlContent'] = html
        if message.reply_to:
            replies = _parse_recipients(message.reply_to)
            if replies:
                payload['replyTo'] = replies[0]
        return payload


class ResendEmailBackend(_HTTPSApiEmailBackend):
    """Send emails via Resend REST API (https://api.resend.com/emails)."""

    provider_name = 'Resend'
    api_url = 'https://api.resend.com/emails'

    def _get_api_key(self):
        return (getattr(settings, 'RESEND_API_KEY', '') or '').strip()

    def _build_headers(self, api_key):
        return {
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'User-Agent': 'TrustVault/1.0',
        }

    def _build_payload(self, message):
        payload = {
            'from': (message.from_email or getattr(settings, 'DEFAULT_FROM_EMAIL', '')).strip(),
            'to': list(message.to),
            'subject': message.subject,
            'text': message.body or '',
        }
        if message.cc:
            payload['cc'] = list(message.cc)
        if message.bcc:
            payload['bcc'] = list(message.bcc)
        html = _html_body(message)
        if html:
            payload['html'] = html
        if message.reply_to:
            payload['reply_to'] = list(message.reply_to)
        return payload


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
