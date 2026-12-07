"""Extra hardening tests found during the pre-submission security review."""

from unittest.mock import patch

from django.contrib.admin.sites import AdminSite
from django.contrib.auth.models import User
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from documents.admin import DocumentAdmin, DocumentShareAdmin
from documents.models import Document, DocumentShare

from .base import grant, make_document, make_user


class AdminIsReadOnlyTests(TestCase):
    def test_document_admin_cannot_mutate(self):
        admin_view = DocumentAdmin(Document, AdminSite())
        self.assertFalse(admin_view.has_add_permission(request=None))
        self.assertFalse(admin_view.has_change_permission(request=None))
        self.assertFalse(admin_view.has_delete_permission(request=None))

    def test_share_admin_cannot_mutate(self):
        admin_view = DocumentShareAdmin(DocumentShare, AdminSite())
        self.assertFalse(admin_view.has_add_permission(request=None))
        self.assertFalse(admin_view.has_change_permission(request=None))
        self.assertFalse(admin_view.has_delete_permission(request=None))


class InputValidationTests(TestCase):
    def setUp(self):
        self.owner = make_user('owner')
        self.viewer = make_user('viewer')
        self.document = make_document(self.owner)

    def test_invalid_revoke_user_id_is_not_a_500(self):
        grant(self.document, self.viewer)
        self.client.force_login(self.owner)

        response = self.client.post(
            reverse('revoke_document', args=[self.document.id]),
            {'user_id': 'not-an-integer'},
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            DocumentShare.objects.filter(
                document=self.document, user=self.viewer
            ).exists()
        )

    @patch('documents.storage.upload_bytes')
    def test_uploaded_filename_is_sanitised(self, upload):
        self.client.force_login(self.owner)
        uploaded = SimpleUploadedFile(
            '..\\..\\evil.pdf',
            b'%PDF-1.4 harmless',
            content_type='application/pdf',
        )

        response = self.client.post(
            reverse('upload_document'),
            {'title': 'Safe', 'file': uploaded},
        )
        self.assertEqual(response.status_code, 302)
        document = Document.objects.get(title='Safe')
        self.assertEqual(document.original_filename, 'evil.pdf')
        self.assertNotIn('..', document.storage_path)
        self.assertTrue(document.storage_path.startswith('users/'))

    @patch('documents.storage.upload_bytes')
    def test_empty_file_is_rejected(self, upload):
        self.client.force_login(self.owner)
        uploaded = SimpleUploadedFile('empty.txt', b'', content_type='text/plain')

        response = self.client.post(
            reverse('upload_document'),
            {'title': 'Empty', 'file': uploaded},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(Document.objects.filter(title='Empty').count(), 0)
        upload.assert_not_called()

    def test_case_colliding_username_does_not_crash_share_form(self):
        # Simulate two accounts created outside the registration form (e.g. by
        # an admin) whose names differ only in case.
        User.objects.create_user('Bob', password='Passw0rd!123')
        User.objects.create_user('bob', password='Passw0rd!123')
        self.client.force_login(self.owner)

        response = self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'BOB', 'permission': 'view'},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(DocumentShare.objects.count(), 0)

        response = self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'Bob', 'permission': 'view'},
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            DocumentShare.objects.filter(
                document=self.document,
                user__username='Bob',
            ).exists()
        )

    def test_registration_rejects_case_only_duplicate(self):
        make_user('Bob')
        response = self.client.post(
            reverse('register'),
            {
                'username': 'bob',
                'email': 'bob@example.com',
                'password1': 'Passw0rd!123',
                'password2': 'Passw0rd!123',
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='bob').exists())


class PreviewLeakTests(TestCase):
    def setUp(self):
        self.owner = make_user('owner')
        self.viewer = make_user('viewer')

    @patch(
        'documents.preview.render_image_png',
        return_value=b'\x89PNG\r\n\x1a\nwatermarked',
    )
    @patch(
        'documents.storage.download_bytes',
        return_value=b'ORIGINAL-IMAGE-BYTES',
    )
    def test_view_only_image_never_returns_original_bytes(
        self, download, render
    ):
        document = make_document(
            self.owner,
            title='Photo',
            content_type='image/png',
            extension='.png',
        )
        grant(document, self.viewer, DocumentShare.Permission.VIEW)
        self.client.force_login(self.viewer)

        response = self.client.get(
            reverse('view_document', args=[document.id])
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'image/png')
        self.assertNotIn(b'ORIGINAL-IMAGE-BYTES', response.content)
        self.assertIn(b'watermarked', response.content)
        render.assert_called_once()

    @patch(
        'documents.storage.download_bytes',
        return_value=b'confidential text',
    )
    def test_view_only_text_is_rendered_as_html_preview(self, download):
        document = make_document(
            self.owner,
            title='Notes',
            content_type='text/plain',
            extension='.txt',
        )
        grant(document, self.viewer, DocumentShare.Permission.VIEW)
        self.client.force_login(self.viewer)

        response = self.client.get(
            reverse('view_document', args=[document.id])
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'text/html; charset=utf-8')
        self.assertContains(response, 'confidential text')
        self.assertNotIn('Content-Disposition', response)


class CsrfEnforcementTests(TestCase):
    def setUp(self):
        self.owner = make_user('owner')
        self.viewer = make_user('viewer')
        self.document = make_document(self.owner)
        self.client = Client(enforce_csrf_checks=True)
        self.client.force_login(self.owner)

    def test_share_without_csrf_token_is_rejected(self):
        response = self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'viewer', 'permission': 'view'},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(DocumentShare.objects.count(), 0)

    def test_share_with_valid_csrf_token_succeeds(self):
        self.client.get(
            reverse('document_detail', args=[self.document.id])
        )
        token = self.client.cookies['csrftoken'].value

        response = self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'viewer', 'permission': 'view'},
            HTTP_X_CSRFTOKEN=token,
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            DocumentShare.objects.filter(
                document=self.document, user=self.viewer
            ).exists()
        )


@override_settings(
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
    REQUIRE_LOGIN_2FA=False,
    REQUIRE_EMAIL_VERIFICATION=False,
)
class LoginThrottleTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user('owner')

    def tearDown(self):
        cache.clear()

    def _post(self, password):
        return self.client.post(
            reverse('login'),
            {'username': 'owner', 'password': password},
        )

    def test_repeated_failures_are_throttled(self):
        for _ in range(10):
            self.assertEqual(self._post('wrong').status_code, 200)

        self.assertEqual(self._post('wrong').status_code, 429)
        # Even the correct password is blocked while the lockout is active.
        self.assertEqual(self._post('Passw0rd!123').status_code, 429)

    def test_successful_login_clears_failure_counter(self):
        for _ in range(5):
            self._post('wrong')

        self.assertEqual(self._post('Passw0rd!123').status_code, 302)
        self.client.logout()
        self.assertEqual(self._post('wrong').status_code, 200)


@override_settings(
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
    REQUIRE_LOGIN_2FA=False,
    REQUIRE_EMAIL_VERIFICATION=False,
)
class SafeNextRedirectTests(TestCase):
    def setUp(self):
        cache.clear()
        make_user('owner')

    def test_external_next_is_ignored(self):
        response = self.client.post(
            f"{reverse('login')}?next=https://evil.example/phish",
            {'username': 'owner', 'password': 'Passw0rd!123'},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, reverse('dashboard'))

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 test')
    def test_expired_share_denies_all_document_endpoints(self, _download):
        from datetime import timedelta
        from django.utils import timezone
        from tests.base import grant, make_document, make_user
        from documents.models import DocumentShare
        owner = make_user('ownerx')
        viewer = make_user('viewerx')
        doc = make_document(owner, title='expiring')
        share = grant(doc, viewer, DocumentShare.Permission.DOWNLOAD)
        share.expires_at = timezone.now() - timedelta(minutes=1)
        share.save(update_fields=['expires_at'])
        self.client.force_login(viewer)
        for name in ('document_detail', 'view_document', 'download_document'):
            url = reverse(name, args=[doc.id])
            self.assertEqual(self.client.get(url).status_code, 404, name)
        self.assertEqual(self.client.get(reverse('preview_page', args=[doc.id, 1])).status_code, 404)


    def test_internal_next_is_honoured(self):
        response = self.client.post(
            f"{reverse('login')}?next=/documents/",
            {'username': 'owner', 'password': 'Passw0rd!123'},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, '/documents/')

    def test_share_rejects_inactive_user_and_shows_inline_error(self):
        from tests.base import make_document, make_user
        from documents.models import DocumentShare
        owner = make_user('shareowner')
        inactive = make_user('inactiveuser')
        inactive.is_active = False
        inactive.save(update_fields=['is_active'])
        doc = make_document(owner, title='Share Check')

        self.client.force_login(owner)
        resp = self.client.post(
            reverse('share_document', args=[doc.id]),
            {'username': 'inactiveuser', 'permission': 'view'},
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(DocumentShare.objects.filter(document=doc).exists())
        self.assertContains(resp, 'No active user found')

    def test_document_share_is_expired_property(self):
        from datetime import timedelta
        from django.utils import timezone
        from tests.base import grant, make_document, make_user
        from documents.models import DocumentShare
        owner = make_user('expowner')
        viewer = make_user('expviewer')
        doc = make_document(owner, title='Expiry Prop')
        share = grant(doc, viewer, DocumentShare.Permission.VIEW)
        self.assertFalse(share.is_expired)
        share.expires_at = timezone.now() - timedelta(seconds=5)
        self.assertTrue(share.is_expired)
