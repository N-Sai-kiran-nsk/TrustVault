"""G1 / G3 / G4 — server-side authorisation, permission levels, owner control."""

import uuid
from unittest.mock import patch

from django.test import TestCase
from django.urls import reverse

from documents.models import Document, DocumentShare

from .base import grant, make_document, make_user


class AccessControlTests(TestCase):
    def setUp(self):
        self.owner = make_user('owner')
        self.viewer = make_user('viewer')
        self.downloader = make_user('downloader')
        self.stranger = make_user('stranger')
        self.admin = make_user('admin', is_staff=True)
        self.document = make_document(self.owner, title='Board Secrets')

    # -- G1: a stranger cannot reach an unshared document -----------------
    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 x')
    def test_stranger_cannot_view(self, download):
        self.client.force_login(self.stranger)
        response = self.client.get(
            reverse('view_document', args=[self.document.id])
        )
        self.assertEqual(response.status_code, 404)
        download.assert_not_called()

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 x')
    def test_stranger_cannot_download(self, download):
        self.client.force_login(self.stranger)
        response = self.client.get(
            reverse('download_document', args=[self.document.id])
        )
        self.assertEqual(response.status_code, 404)
        download.assert_not_called()

    def test_stranger_cannot_open_detail(self):
        self.client.force_login(self.stranger)
        response = self.client.get(
            reverse('document_detail', args=[self.document.id])
        )
        self.assertEqual(response.status_code, 404)

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 x')
    def test_unknown_uuid_is_rejected(self, download):
        self.client.force_login(self.stranger)
        random_id = uuid.uuid4()
        for name in ('view_document', 'download_document', 'document_detail'):
            response = self.client.get(reverse(name, args=[random_id]))
            self.assertEqual(response.status_code, 404)
        download.assert_not_called()

    def test_anonymous_user_is_redirected_to_login(self):
        response = self.client.get(reverse('my_documents'))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse('login'), response['Location'])

    # -- G3: permission levels are enforced -------------------------------
    @patch('documents.preview.page_count', return_value=1)
    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 ok')
    def test_view_permission_can_view(self, download, page_count):
        grant(self.document, self.viewer, DocumentShare.Permission.VIEW)
        self.client.force_login(self.viewer)

        response = self.client.get(
            reverse('view_document', args=[self.document.id])
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'View-only preview')
        self.assertNotIn(b'%PDF-1.4 ok', response.content)
        download.assert_called_once()

    @patch(
        'documents.preview.render_page_png',
        return_value=b'\x89PNG\r\n\x1a\npreview',
    )
    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 ok')
    def test_view_permission_can_load_preview_page(self, download, render):
        grant(self.document, self.viewer, DocumentShare.Permission.VIEW)
        self.client.force_login(self.viewer)

        response = self.client.get(
            reverse('preview_page', args=[self.document.id, 1])
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'image/png')
        self.assertNotIn(b'%PDF-1.4 ok', response.content)
        download.assert_called_once()
        render.assert_called_once()

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 ok')
    def test_stranger_cannot_load_preview_page(self, download):
        self.client.force_login(self.stranger)

        response = self.client.get(
            reverse('preview_page', args=[self.document.id, 1])
        )
        self.assertEqual(response.status_code, 404)
        download.assert_not_called()

    @patch('documents.preview.page_count', return_value=1)
    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 ok')
    def test_view_only_preview_is_not_cached(self, download, page_count):
        grant(self.document, self.viewer, DocumentShare.Permission.VIEW)
        self.client.force_login(self.viewer)

        response = self.client.get(
            reverse('view_document', args=[self.document.id])
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('no-store', response['Cache-Control'])
        self.assertIn('no-cache', response['Cache-Control'])
        self.assertEqual(response['Pragma'], 'no-cache')

    @patch(
        'documents.preview.render_page_png',
        return_value=b'\x89PNG\r\n\x1a\npreview',
    )
    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 ok')
    def test_preview_image_is_not_cached(self, download, render):
        grant(self.document, self.viewer, DocumentShare.Permission.VIEW)
        self.client.force_login(self.viewer)

        response = self.client.get(
            reverse('preview_page', args=[self.document.id, 1])
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('no-store', response['Cache-Control'])
        self.assertIn('no-cache', response['Cache-Control'])
        self.assertEqual(response['Pragma'], 'no-cache')

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 ok')
    def test_view_permission_cannot_download(self, download):
        grant(self.document, self.viewer, DocumentShare.Permission.VIEW)
        self.client.force_login(self.viewer)

        response = self.client.get(
            reverse('download_document', args=[self.document.id])
        )
        self.assertEqual(response.status_code, 404)
        download.assert_not_called()

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 ok')
    def test_download_permission_can_download(self, download):
        grant(self.document, self.downloader, DocumentShare.Permission.DOWNLOAD)
        self.client.force_login(self.downloader)

        response = self.client.get(
            reverse('download_document', args=[self.document.id])
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('attachment', response['Content-Disposition'])

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 ok')
    def test_download_permission_can_also_view(self, download):
        grant(self.document, self.downloader, DocumentShare.Permission.DOWNLOAD)
        self.client.force_login(self.downloader)

        response = self.client.get(
            reverse('view_document', args=[self.document.id])
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('inline', response['Content-Disposition'])

    # -- G4: only the owner (or admin) can share / revoke / delete -------
    def test_non_owner_cannot_share(self):
        self.client.force_login(self.stranger)
        response = self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'viewer', 'permission': 'view'},
        )
        self.assertEqual(response.status_code, 404)
        self.assertEqual(DocumentShare.objects.count(), 0)

    def test_non_owner_cannot_revoke(self):
        share = grant(self.document, self.viewer)
        self.client.force_login(self.stranger)

        response = self.client.post(
            reverse('revoke_document', args=[self.document.id]),
            {'user_id': self.viewer.id},
        )
        self.assertEqual(response.status_code, 404)
        self.assertTrue(DocumentShare.objects.filter(pk=share.pk).exists())

    def test_non_owner_cannot_delete(self):
        self.client.force_login(self.stranger)
        response = self.client.post(
            reverse('delete_document', args=[self.document.id]),
        )
        self.assertEqual(response.status_code, 404)
        self.document.refresh_from_db()
        self.assertFalse(self.document.is_deleted)

    def test_owner_can_share_and_change_permission(self):
        self.client.force_login(self.owner)

        self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'viewer', 'permission': 'view'},
        )
        share = DocumentShare.objects.get(
            document=self.document, user=self.viewer
        )
        self.assertEqual(share.permission, 'view')

        self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'viewer', 'permission': 'download'},
        )
        share.refresh_from_db()
        self.assertEqual(share.permission, 'download')
        # Sharing again updates rather than duplicating the grant.
        self.assertEqual(
            DocumentShare.objects.filter(
                document=self.document, user=self.viewer
            ).count(),
            1,
        )

    def test_owner_cannot_share_with_self(self):
        self.client.force_login(self.owner)
        self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'owner', 'permission': 'view'},
        )
        self.assertEqual(DocumentShare.objects.count(), 0)

    def test_share_with_unknown_username_is_ignored(self):
        self.client.force_login(self.owner)
        self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'does-not-exist', 'permission': 'view'},
        )
        self.assertEqual(DocumentShare.objects.count(), 0)

    def test_state_changing_endpoints_require_post(self):
        self.client.force_login(self.owner)
        for name in ('share_document', 'revoke_document', 'delete_document'):
            response = self.client.get(reverse(name, args=[self.document.id]))
            self.assertEqual(response.status_code, 405)

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 ok')
    def test_admin_has_full_access(self, download):
        self.client.force_login(self.admin)

        self.assertEqual(
            self.client.get(
                reverse('view_document', args=[self.document.id])
            ).status_code,
            200,
        )
        self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'viewer', 'permission': 'view'},
        )
        self.assertTrue(
            DocumentShare.objects.filter(
                document=self.document, user=self.viewer
            ).exists()
        )

    def test_owner_can_delete_and_document_becomes_unreachable(self):
        share = grant(self.document, self.viewer)
        self.client.force_login(self.owner)

        with patch('documents.storage.delete_bytes') as delete:
            response = self.client.post(
                reverse('delete_document', args=[self.document.id]),
            )
        self.assertEqual(response.status_code, 302)
        delete.assert_called_once()

        self.document.refresh_from_db()
        self.assertTrue(self.document.is_deleted)
        self.assertFalse(DocumentShare.objects.filter(pk=share.pk).exists())

        self.client.force_login(self.viewer)
        self.assertEqual(
            self.client.get(
                reverse('view_document', args=[self.document.id])
            ).status_code,
            404,
        )
