"""G2 — revocation takes effect immediately on every existing path."""

from unittest.mock import patch

from django.test import TestCase
from django.urls import reverse

from documents.models import DocumentShare

from .base import grant, make_document, make_user


class RevocationTests(TestCase):
    def setUp(self):
        self.owner = make_user('owner')
        self.user = make_user('colleague')
        self.document = make_document(self.owner, title='Salary Data')

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 data')
    def test_access_works_before_revoke(self, download):
        grant(self.document, self.user, DocumentShare.Permission.DOWNLOAD)
        self.client.force_login(self.user)

        self.assertEqual(
            self.client.get(
                reverse('view_document', args=[self.document.id])
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(
                reverse('download_document', args=[self.document.id])
            ).status_code,
            200,
        )

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 data')
    def test_all_paths_refused_immediately_after_revoke(self, download):
        grant(self.document, self.user, DocumentShare.Permission.DOWNLOAD)

        # The exact URLs that worked a moment ago.
        view_url = reverse('view_document', args=[self.document.id])
        download_url = reverse('download_document', args=[self.document.id])
        detail_url = reverse('document_detail', args=[self.document.id])

        self.client.force_login(self.owner)
        self.client.post(
            reverse('revoke_document', args=[self.document.id]),
            {'user_id': self.user.id},
        )
        self.assertFalse(
            DocumentShare.objects.filter(
                document=self.document, user=self.user
            ).exists()
        )

        download.reset_mock()
        self.client.force_login(self.user)

        self.assertEqual(self.client.get(view_url).status_code, 404)
        self.assertEqual(self.client.get(download_url).status_code, 404)
        self.assertEqual(self.client.get(detail_url).status_code, 404)
        # Authorisation must fail before the file is ever fetched.
        download.assert_not_called()

    @patch('documents.preview.page_count', return_value=1)
    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 data')
    def test_regranting_restores_access(self, download, page_count):
        grant(self.document, self.user, DocumentShare.Permission.VIEW)
        self.client.force_login(self.owner)
        self.client.post(
            reverse('revoke_document', args=[self.document.id]),
            {'user_id': self.user.id},
        )
        self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'colleague', 'permission': 'view'},
        )

        self.client.force_login(self.user)
        self.assertEqual(
            self.client.get(
                reverse('view_document', args=[self.document.id])
            ).status_code,
            200,
        )

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 data')
    def test_preview_page_refused_after_revoke(self, download):
        grant(self.document, self.user, DocumentShare.Permission.VIEW)
        preview_url = reverse(
            'preview_page', args=[self.document.id, 1]
        )

        self.client.force_login(self.owner)
        self.client.post(
            reverse('revoke_document', args=[self.document.id]),
            {'user_id': self.user.id},
        )

        self.client.force_login(self.user)
        self.assertEqual(self.client.get(preview_url).status_code, 404)
        download.assert_not_called()

    def test_revoke_nonexistent_share_is_safe(self):
        self.client.force_login(self.owner)
        response = self.client.post(
            reverse('revoke_document', args=[self.document.id]),
            {'user_id': self.user.id},
        )
        # Redirects back with an error message; nothing breaks.
        self.assertEqual(response.status_code, 302)
