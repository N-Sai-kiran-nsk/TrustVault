"""Regression tests for the QA remediation pass."""

from django.contrib.auth.models import User
from django.core import mail
from django.core.cache import cache
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse

from accounts.models import PeerRecoveryRequest, TrustedContact
from audit.models import AuditAction, AuditLog
from audit.views import _csv_safe
from config.net import client_ip
from tests.base import make_user


@override_settings(
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
    EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend',
    REQUIRE_EMAIL_VERIFICATION=False,
    REQUIRE_LOGIN_2FA=False,
)
class RegistrationWithoutVerificationTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_registration_signs_in_without_sending_email(self):
        response = self.client.post(
            reverse('register'),
            {
                'username': 'fresh',
                'email': 'fresh@example.com',
                'password1': 'Passw0rd!123',
                'password2': 'Passw0rd!123',
            },
        )
        self.assertRedirects(response, reverse('dashboard'))
        user = User.objects.get(username='fresh')
        self.assertTrue(user.is_active)
        self.assertEqual(len(mail.outbox), 0)
        self.assertEqual(
            AuditLog.objects.filter(action=AuditAction.REGISTER).count(), 1
        )
        # The session is authenticated, so the dashboard is reachable.
        self.assertEqual(self.client.get(reverse('dashboard')).status_code, 200)

    def test_duplicate_registration_does_not_reveal_which_field_exists(self):
        make_user('taken', email='taken@example.com')
        response = self.client.post(
            reverse('register'),
            {
                'username': 'taken',
                'email': 'different@example.com',
                'password1': 'Passw0rd!123',
                'password2': 'Passw0rd!123',
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'An account with those details already exists')
        self.assertNotContains(response, 'username already exists')
        self.assertNotContains(response, 'email already exists')


@override_settings(
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
    EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend',
)
class PeerRecoveryAuditAndNeutralityTests(TestCase):
    def setUp(self):
        cache.clear()
        self.owner = make_user('owner', email='owner@example.com')
        self.contact = make_user('contact', email='contact@example.com')
        self.stranger = make_user('stranger', email='stranger@example.com')

    def test_trusted_contact_changes_are_audited(self):
        self.client.force_login(self.owner)
        self.client.post(reverse('trusted_contact_add'), {'username': 'contact'})
        self.client.post(
            reverse('trusted_contact_remove', args=[self.contact.id])
        )

        self.assertEqual(
            AuditLog.objects.filter(action=AuditAction.TRUSTED_CONTACT_ADDED).count(),
            1,
        )
        self.assertEqual(
            AuditLog.objects.filter(action=AuditAction.TRUSTED_CONTACT_REMOVED).count(),
            1,
        )

    def test_recovery_request_is_audited(self):
        TrustedContact.objects.create(owner=self.owner, contact=self.contact)
        self.client.post(reverse('password_reset_peer'), {'username': 'owner'})
        self.assertEqual(
            AuditLog.objects.filter(action=AuditAction.RECOVERY_REQUESTED).count(), 1
        )

        req = PeerRecoveryRequest.objects.get(owner=self.owner)
        self.client.force_login(self.contact)
        self.client.post(reverse('approve_recovery', args=[req.token]))
        self.assertEqual(
            AuditLog.objects.filter(action=AuditAction.RECOVERY_APPROVED).count(), 1
        )

        # The owner can see the approval in their scoped audit view because it
        # targets them, even though the trusted contact performed the action.
        self.client.force_login(self.owner)
        response = self.client.get(reverse('audit_logs'))
        self.assertContains(response, 'Recovery approved')

    def test_ineligible_peer_recovery_has_neutral_status_page(self):
        response = self.client.post(
            reverse('password_reset_peer'), {'username': 'nobody-here'}
        )
        self.assertRedirects(response, reverse('password_reset_peer'))
        self.assertFalse(PeerRecoveryRequest.objects.exists())
        token = self.client.session['peer_recovery_token']
        # The decoy must look exactly like a real token, not a marked value.
        self.assertRegex(token, r'^[A-Za-z0-9_-]{32}$')

        # The status page must not reveal that the account was ineligible.
        status = self.client.get(reverse('password_reset_peer_status'), follow=True)
        self.assertEqual(status.status_code, 200)
        self.assertContains(status, 'Waiting for approval')
        self.assertNotContains(status, 'not found')

    def test_real_peer_recovery_token_has_the_same_shape(self):
        TrustedContact.objects.create(owner=self.owner, contact=self.contact)
        self.client.post(reverse('password_reset_peer'), {'username': 'owner'})
        token = self.client.session['peer_recovery_token']
        self.assertRegex(token, r'^[A-Za-z0-9_-]{32}$')

    @override_settings(PEER_RECOVERY_TTL_MINUTES=0)
    def test_decoy_recovery_expires_like_a_real_request(self):
        self.client.post(
            reverse('password_reset_peer'), {'username': 'nobody-here'}
        )
        status = self.client.get(reverse('password_reset_peer_status'), follow=True)
        self.assertEqual(status.status_code, 200)
        self.assertContains(status, 'Expired')
        self.assertNotContains(status, 'Waiting for approval')


@override_settings(
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
    REQUIRE_LOGIN_2FA=False,
    REQUIRE_EMAIL_VERIFICATION=False,
)
class LoginThrottleScopeTests(TestCase):
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_otp_failures_do_not_lock_the_password_login_bucket(self):
        from accounts import throttle

        ip = '203.0.113.10'
        for _ in range(10):
            throttle.record_failure(ip, 'owner', scope='2fa')
        self.assertFalse(throttle.is_locked(ip, 'owner', scope='login'))
        self.assertTrue(throttle.is_locked(ip, 'owner', scope='2fa'))

    def test_peer_recovery_uses_its_own_bucket(self):
        from accounts import throttle

        ip = '203.0.113.11'
        for _ in range(11):
            self.client.post(
                reverse('password_reset_peer'),
                {'username': 'nobody'},
                REMOTE_ADDR=ip,
            )
        self.assertTrue(
            throttle.is_locked(ip, 'pwreset-peer:nobody', scope='pwreset-peer')
        )
        self.assertFalse(throttle.is_locked(ip, 'owner', scope='login'))


class PasswordResetThrottleTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user('owner', email='owner@example.com')

    @override_settings(
        EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend',
        LOGIN_THROTTLE_MAX_ATTEMPTS=2,
    )
    def test_email_link_reset_is_throttled(self):
        self.client.post(reverse('password_reset_email'), {'email': 'owner@example.com'})
        self.client.post(reverse('password_reset_email'), {'email': 'owner@example.com'})
        response = self.client.post(
            reverse('password_reset_email'), {'email': 'owner@example.com'}
        )
        self.assertEqual(response.status_code, 429)


class SecurityHeaderTests(TestCase):
    def test_csp_and_permissions_policy_are_sent(self):
        response = self.client.get(reverse('login'))
        self.assertIn('Content-Security-Policy', response)
        self.assertIn('Permissions-Policy', response)
        self.assertEqual(response['Cross-Origin-Resource-Policy'], 'same-origin')

    def test_render_server_header_is_removed(self):
        response = self.client.get(reverse('login'))
        self.assertNotIn('X-Render-Origin-Server', response)

    def test_robots_and_favicon_are_served(self):
        robots = self.client.get('/robots.txt')
        self.assertEqual(robots.status_code, 200)
        self.assertIn(b'Disallow: /', robots.content)
        favicon = self.client.get('/favicon.ico')
        self.assertEqual(favicon.status_code, 200)
        self.assertEqual(favicon['Content-Type'], 'image/svg+xml')

    def test_method_not_allowed_is_branded(self):
        user = make_user('owner')
        self.client.force_login(user)
        response = self.client.get(reverse('trusted_contact_add'))
        self.assertEqual(response.status_code, 405)
        self.assertContains(response, 'Method not allowed', status_code=405)

    def test_anonymous_404_is_branded(self):
        response = self.client.get('/does-not-exist/')
        self.assertEqual(response.status_code, 404)
        self.assertContains(response, 'Page not found', status_code=404)
        self.assertContains(response, 'Go to sign in', status_code=404)

    def test_anonymous_csrf_failure_is_branded(self):
        client = Client(enforce_csrf_checks=True)
        response = client.post(
            reverse('login'), {'username': 'someone', 'password': 'wrong'}
        )
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access denied', status_code=403)
        self.assertContains(response, 'Go to sign in', status_code=403)


class ClientIpTests(TestCase):
    def test_forwarded_header_is_used_when_configured(self):
        request = RequestFactory().get(
            '/',
            HTTP_CF_CONNECTING_IP='198.51.100.7',
            REMOTE_ADDR='10.0.0.1',
        )
        with override_settings(CLIENT_IP_HEADER='CF-Connecting-IP'):
            self.assertEqual(client_ip(request), '198.51.100.7')

    def test_invalid_forwarded_header_falls_back_to_remote_addr(self):
        request = RequestFactory().get(
            '/',
            HTTP_CF_CONNECTING_IP='not-an-ip',
            REMOTE_ADDR='10.0.0.1',
        )
        with override_settings(CLIENT_IP_HEADER='CF-Connecting-IP'):
            self.assertEqual(client_ip(request), '10.0.0.1')


class LoginAccessibilityTests(TestCase):
    def test_invalid_login_associates_error_with_fields(self):
        make_user('owner')
        response = self.client.post(
            reverse('login'),
            {'username': 'owner', 'password': 'wrong'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'id="login-error"')
        self.assertContains(response, 'role="alert"')
        self.assertContains(response, 'aria-invalid="true"')
        self.assertContains(response, 'aria-describedby="login-error"')

    def test_nav_toggle_controls_the_navigation_rail(self):
        user = make_user('owner')
        self.client.force_login(user)
        response = self.client.get(reverse('dashboard'))
        self.assertContains(response, 'aria-controls="nav-rail"')
        self.assertContains(response, 'id="nav-rail"')


class AdminLoginThrottleTests(TestCase):
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    @override_settings(LOGIN_THROTTLE_MAX_ATTEMPTS=2)
    def test_failed_admin_logins_are_throttled(self):
        for _ in range(2):
            response = self.client.post(
                '/admin/login/',
                {'username': 'admin', 'password': 'wrong'},
            )
            self.assertNotEqual(response.status_code, 429)
        response = self.client.post(
            '/admin/login/',
            {'username': 'admin', 'password': 'wrong'},
        )
        self.assertEqual(response.status_code, 429)
        self.assertContains(response, 'Too many requests', status_code=429)
        self.assertIn('Retry-After', response)


class AdminLoginAuditTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_successful_admin_login_is_audited(self):
        make_user('adminuser', is_staff=True)
        response = self.client.post(
            '/admin/login/',
            {'username': 'adminuser', 'password': 'Passw0rd!123'},
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            AuditLog.objects.filter(
                action=AuditAction.LOGIN,
                actor__username='adminuser',
            ).exists()
        )


class CsvFormulaTests(TestCase):
    def test_leading_whitespace_does_not_bypass_formula_neutralisation(self):
        self.assertTrue(_csv_safe('\t=SUM(A1)').startswith("'"))
        self.assertTrue(_csv_safe('  @cmd').startswith("'"))
        self.assertEqual(_csv_safe('plain text'), 'plain text')
