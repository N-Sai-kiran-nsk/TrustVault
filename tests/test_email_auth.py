"""Tests for email login, verification, and 2FA."""

from django.contrib.auth.models import User
from django.core import mail
from django.test import TestCase, override_settings
from django.urls import reverse

from datetime import timedelta

from django.utils import timezone

from accounts.models import EmailOTP, PeerRecoveryRequest, TrustedContact
from tests.base import make_user


@override_settings(
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
    EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend',
    REQUIRE_EMAIL_VERIFICATION=False,
    REQUIRE_LOGIN_2FA=False,
)
class EmailAuthBasicTests(TestCase):
    def setUp(self):
        self.user = make_user('owner', email='owner@example.com')

    def test_login_with_email(self):
        response = self.client.post(
            reverse('login'),
            {'username': 'owner@example.com', 'password': 'Passw0rd!123'},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('dashboard'))

    def test_login_with_username_still_works(self):
        response = self.client.post(
            reverse('login'),
            {'username': 'owner', 'password': 'Passw0rd!123'},
        )
        self.assertEqual(response.status_code, 302)

    def test_login_with_wrong_password_fails(self):
        response = self.client.post(
            reverse('login'),
            {'username': 'owner@example.com', 'password': 'wrong'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Invalid username or password')

    def test_ambiguous_email_does_not_authenticate(self):
        User.objects.create_user('other', email='owner@example.com', password='OtherPass!123')
        response = self.client.post(
            reverse('login'),
            {'username': 'owner@example.com', 'password': 'Passw0rd!123'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Invalid username or password')


@override_settings(
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
    EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend',
    REQUIRE_EMAIL_VERIFICATION=False,
    REQUIRE_LOGIN_2FA=False,
)
class PasswordResetTests(TestCase):
    def setUp(self):
        self.user = make_user('owner', email='owner@example.com')

    def test_password_reset_hub_renders_options(self):
        response = self.client.get(reverse('password_reset'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Choose a recovery option')
        self.assertContains(response, reverse('password_reset_email'))
        self.assertContains(response, reverse('password_reset_otp'))
        self.assertContains(response, reverse('password_reset_peer'))

    def test_password_reset_sends_email_for_known_account(self):
        response = self.client.post(
            reverse('password_reset_email'),
            {'email': 'owner@example.com'},
        )
        self.assertRedirects(response, reverse('password_reset_done'))
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn('Reset your TrustVault password', mail.outbox[0].subject)
        self.assertIn('/accounts/reset/', mail.outbox[0].body)

    def test_password_reset_unknown_email_is_silent(self):
        response = self.client.post(
            reverse('password_reset_email'),
            {'email': 'nobody@example.com'},
        )
        self.assertRedirects(response, reverse('password_reset_done'))
        self.assertEqual(len(mail.outbox), 0)

    def test_password_reset_confirm_sets_new_password(self):
        self.client.post(reverse('password_reset_email'), {'email': 'owner@example.com'})
        body = mail.outbox[0].body
        import re
        m = re.search(r'(/accounts/reset/\S+)', body)
        self.assertIsNotNone(m)
        reset_path = m.group(1)

        response = self.client.get(reset_path, follow=True)
        self.assertEqual(response.status_code, 200)
        post_url = response.redirect_chain[-1][0] if response.redirect_chain else reset_path

        response = self.client.post(
            post_url,
            {'new_password1': 'NewPassw0rd!456', 'new_password2': 'NewPassw0rd!456'},
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password('NewPassw0rd!456'))

    def test_password_reset_delivery_failure_surfaces_error(self):
        from unittest.mock import patch

        with patch('django.core.mail.EmailMultiAlternatives.send', side_effect=OSError('SMTP blocked')):
            response = self.client.post(
                reverse('password_reset_email'),
                {'email': 'owner@example.com'},
                follow=True,
            )
        self.assertRedirects(response, reverse('password_reset_email'))
        self.assertContains(response, 'Could not send reset email')

    @override_settings(
        EMAIL_BACKEND='accounts.email_backends.BrevoEmailBackend',
        BREVO_API_KEY='brevo-test-key',
        DEFAULT_FROM_EMAIL='TrustVault <sender@example.com>',
    )
    def test_brevo_email_backend_sends_https_payload(self):
        import json
        from unittest.mock import MagicMock, patch

        fake_resp = MagicMock()
        fake_resp.status = 201
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.__exit__.return_value = False

        with patch('accounts.email_backends.urllib.request.urlopen', return_value=fake_resp) as mock_open:
            response = self.client.post(
                reverse('password_reset_email'),
                {'email': 'owner@example.com'},
            )
        self.assertRedirects(response, reverse('password_reset_done'))
        self.assertEqual(mock_open.call_count, 1)
        req = mock_open.call_args[0][0]
        self.assertEqual(req.full_url, 'https://api.brevo.com/v3/smtp/email')
        self.assertEqual(req.get_header('Api-key'), 'brevo-test-key')
        payload = json.loads(req.data.decode('utf-8'))
        self.assertEqual(payload['sender'], {'email': 'sender@example.com', 'name': 'TrustVault'})
        self.assertEqual(payload['to'], [{'email': 'owner@example.com'}])
        self.assertIn('/accounts/reset/', payload['textContent'])

    @override_settings(
        EMAIL_BACKEND='accounts.email_backends.ResendEmailBackend',
        RESEND_API_KEY='resend-test-key',
        DEFAULT_FROM_EMAIL='TrustVault <sender@example.com>',
    )
    def test_resend_email_backend_sends_https_payload(self):
        import json
        from unittest.mock import MagicMock, patch

        fake_resp = MagicMock()
        fake_resp.status = 200
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.__exit__.return_value = False

        with patch('accounts.email_backends.urllib.request.urlopen', return_value=fake_resp) as mock_open:
            response = self.client.post(
                reverse('password_reset_email'),
                {'email': 'owner@example.com'},
            )
        self.assertRedirects(response, reverse('password_reset_done'))
        self.assertEqual(mock_open.call_count, 1)
        req = mock_open.call_args[0][0]
        self.assertEqual(req.full_url, 'https://api.resend.com/emails')
        self.assertEqual(req.get_header('Authorization'), 'Bearer resend-test-key')
        payload = json.loads(req.data.decode('utf-8'))
        self.assertEqual(payload['to'], ['owner@example.com'])
        self.assertIn('/accounts/reset/', payload['text'])


@override_settings(
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
    EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend',
    REQUIRE_EMAIL_VERIFICATION=True,
    REQUIRE_LOGIN_2FA=True,
    EMAIL_OTP_RESEND_SECONDS=0,
)
class EmailVerificationAnd2FATests(TestCase):
    def test_register_requires_email_verification(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': 'newuser',
                'email': 'new@example.com',
                'password1': 'Passw0rd!123',
                'password2': 'Passw0rd!123',
            },
        )
        self.assertRedirects(response, reverse('verify_email'))
        user = User.objects.get(username='newuser')
        self.assertFalse(user.is_active)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn('Verify your TrustVault email', mail.outbox[0].subject)

        otp = EmailOTP.objects.get(user=user, purpose=EmailOTP.Purpose.EMAIL_VERIFY)
        # get code by brute-forcing not possible; instead verify via stored hash by generating known code path
        # We'll extract by checking the email body contains 6 digits
        import re
        m = re.search(r'\b(\d{6})\b', mail.outbox[0].body)
        self.assertIsNotNone(m)
        code = m.group(1)

        response = self.client.post(reverse('verify_email'), {'code': code})
        self.assertRedirects(response, reverse('login'))
        user.refresh_from_db()
        self.assertTrue(user.is_active)

    def test_login_requires_2fa_code(self):
        user = make_user('owner', email='owner@example.com')
        response = self.client.post(
            reverse('login'),
            {'username': 'owner', 'password': 'Passw0rd!123'},
        )
        self.assertRedirects(response, reverse('login_2fa'))
        self.assertEqual(len(mail.outbox), 1)
        import re
        code = re.search(r'\b(\d{6})\b', mail.outbox[0].body).group(1)
        response = self.client.post(reverse('login_2fa'), {'code': code})
        self.assertRedirects(response, reverse('dashboard'))
        # session is authenticated
        response = self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code, 200)

    def test_wrong_2fa_code_does_not_login(self):
        make_user('owner', email='owner@example.com')
        self.client.post(reverse('login'), {'username': 'owner', 'password': 'Passw0rd!123'})
        response = self.client.post(reverse('login_2fa'), {'code': '000000'})
        self.assertEqual(response.status_code, 200)
        response = self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code, 302)  # redirected to login

    def test_unverified_user_with_correct_password_gets_verification_flow(self):
        user = make_user('pending', email='pending@example.com')
        user.is_active = False
        user.save(update_fields=['is_active'])
        response = self.client.post(reverse('login'), {'username': 'pending', 'password': 'Passw0rd!123'})
        self.assertRedirects(response, reverse('verify_email'))
        self.assertEqual(len(mail.outbox), 1)

    def test_unverified_user_with_wrong_password_gets_generic_error(self):
        user = make_user('pending2', email='pending2@example.com')
        user.is_active = False
        user.save(update_fields=['is_active'])
        response = self.client.post(reverse('login'), {'username': 'pending2', 'password': 'wrong'})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Invalid username or password')
        self.assertNotContains(response, 'verify your email')
        self.assertEqual(len(mail.outbox), 0)


@override_settings(
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
    EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend',
)
class PeerRecoveryTests(TestCase):
    def setUp(self):
        self.owner = make_user('owner', email='owner@example.com')
        self.contact = make_user('contact', email='contact@example.com')
        self.other = make_user('other', email='other@example.com')

    def test_owner_can_add_and_remove_trusted_contact(self):
        self.client.force_login(self.owner)
        resp = self.client.post(reverse('trusted_contact_add'), {'username': 'contact'})
        self.assertRedirects(resp, reverse('trusted_contacts'))
        self.assertTrue(TrustedContact.objects.filter(owner=self.owner, contact=self.contact).exists())
        resp = self.client.post(reverse('trusted_contact_remove', args=[self.contact.id]))
        self.assertRedirects(resp, reverse('trusted_contacts'))
        self.assertFalse(TrustedContact.objects.filter(owner=self.owner, contact=self.contact).exists())

    def test_cannot_add_self_as_trusted_contact(self):
        self.client.force_login(self.owner)
        self.client.post(reverse('trusted_contact_add'), {'username': 'owner'})
        self.assertFalse(TrustedContact.objects.filter(owner=self.owner, contact=self.owner).exists())

    def test_peer_recovery_request_approve_and_reset(self):
        TrustedContact.objects.create(owner=self.owner, contact=self.contact)
        resp = self.client.post(reverse('password_reset_peer'), {'username': 'owner'})
        self.assertEqual(resp.status_code, 302)
        req = PeerRecoveryRequest.objects.get(owner=self.owner)
        self.assertEqual(req.status, PeerRecoveryRequest.Status.PENDING)

        # non-contact cannot approve
        self.client.force_login(self.other)
        resp = self.client.post(reverse('approve_recovery', args=[req.token]))
        req.refresh_from_db()
        self.assertEqual(req.status, PeerRecoveryRequest.Status.PENDING)

        # contact approves
        self.client.force_login(self.contact)
        resp = self.client.post(reverse('approve_recovery', args=[req.token]))
        self.assertRedirects(resp, reverse('recovery_approvals'))
        req.refresh_from_db()
        self.assertEqual(req.status, PeerRecoveryRequest.Status.APPROVED)
        self.assertEqual(req.approved_by_id, self.contact.id)

        # owner sets new password from original recovery session (separate browser)
        owner_client = self.client_class()
        session = owner_client.session
        session['peer_recovery_token'] = req.token
        session['peer_recovery_secret'] = 's'
        session.save()
        resp = owner_client.post(reverse('password_reset_peer_confirm', args=[req.token]), {
            'username': 'owner',
            'request_id': req.token,
            'new_password1': 'NewPassw0rd!999',
            'new_password2': 'NewPassw0rd!999',
        })
        self.assertRedirects(resp, reverse('login'))
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.check_password('NewPassw0rd!999'))
        req.refresh_from_db()
        self.assertEqual(req.status, PeerRecoveryRequest.Status.USED)

    def test_peer_recovery_rejects_wrong_username_and_unapproved(self):
        TrustedContact.objects.create(owner=self.owner, contact=self.contact)
        self.client.post(reverse('password_reset_peer'), {'username': 'owner'})
        req = PeerRecoveryRequest.objects.get(owner=self.owner)
        # unapproved
        session = self.client.session
        session['peer_recovery_token'] = req.token
        session['peer_recovery_secret'] = 's'
        session.save()
        resp = self.client.get(reverse('password_reset_peer_confirm', args=[req.token]))
        self.assertEqual(resp.status_code, 302)

        # approve then wrong username
        req.approve(self.contact)
        resp = self.client.post(reverse('password_reset_peer_confirm', args=[req.token]), {
            'username': 'someone-else',
            'request_id': req.token,
            'new_password1': 'NewPassw0rd!999',
            'new_password2': 'NewPassw0rd!999',
        })
        self.assertEqual(resp.status_code, 200)
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.check_password('Passw0rd!123'))

    def test_expired_peer_recovery_cannot_be_used(self):
        TrustedContact.objects.create(owner=self.owner, contact=self.contact)
        req = PeerRecoveryRequest.create_for(self.owner, ttl_minutes=30)
        req.status = PeerRecoveryRequest.Status.APPROVED
        req.approved_by = self.contact
        req.expires_at = timezone.now() - timedelta(minutes=1)
        req.save()
        session = self.client.session
        session['peer_recovery_token'] = req.token
        session['peer_recovery_secret'] = 's'
        session.save()
        resp = self.client.post(reverse('password_reset_peer_confirm', args=[req.token]), {
            'username': 'owner',
            'request_id': req.token,
            'new_password1': 'NewPassw0rd!999',
            'new_password2': 'NewPassw0rd!999',
        })
        self.assertRedirects(resp, reverse('password_reset_peer'))
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.check_password('Passw0rd!123'))

    def test_trusted_contacts_page_renders_and_rejects_ambiguous_case_match(self):
        User.objects.create_user('Bob', password='Passw0rd!123')
        User.objects.create_user('bob', password='Passw0rd!123')
        self.client.force_login(self.owner)

        page = self.client.get(reverse('trusted_contacts'))
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, 'Trusted contacts')

        resp = self.client.post(
            reverse('trusted_contact_add'),
            {'username': 'BOB'},
            follow=True,
        )
        self.assertContains(resp, 'More than one account matches')
        self.assertFalse(TrustedContact.objects.filter(owner=self.owner).exists())

