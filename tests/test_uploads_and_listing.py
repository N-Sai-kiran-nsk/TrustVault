"""Upload validation and the documents listing pages."""

from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from documents.forms import MAX_UPLOAD_SIZE
from documents.models import Document, DocumentShare

from .base import grant, make_document, make_user


class UploadValidationTests(TestCase):
    def setUp(self):
        self.user = make_user('owner')
        self.client.force_login(self.user)

    def _post(self, name, content, content_type):
        uploaded = SimpleUploadedFile(name, content, content_type=content_type)
        return self.client.post(
            reverse('upload_document'),
            {'title': 'Bad', 'file': uploaded},
        )

    @patch('documents.storage.upload_bytes')
    def test_fake_pdf_contents_rejected(self, upload):
        response = self._post('evil.pdf', b'not really a pdf', 'application/pdf')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(Document.objects.count(), 0)
        upload.assert_not_called()

    @patch('documents.storage.upload_bytes')
    def test_disallowed_extension_rejected(self, upload):
        response = self._post('script.exe', b'MZ\x90\x00', 'application/octet-stream')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(Document.objects.count(), 0)
        upload.assert_not_called()

    @patch('documents.storage.upload_bytes')
    def test_oversize_file_rejected(self, upload):
        payload = b'%PDF-' + b'0' * (MAX_UPLOAD_SIZE + 1)
        response = self._post('big.pdf', payload, 'application/pdf')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(Document.objects.count(), 0)
        upload.assert_not_called()

    @patch('documents.storage.upload_bytes')
    def test_valid_text_file_accepted(self, upload):
        response = self._post('notes.txt', b'hello world', 'text/plain')
        self.assertEqual(response.status_code, 302)
        upload.assert_called_once()

        document = Document.objects.get()
        self.assertEqual(document.content_type, 'text/plain')
        self.assertTrue(document.storage_path.endswith('.txt'))

    def test_uploaded_document_is_private_by_default(self):
        other = make_user('other')
        document = make_document(self.user)

        self.client.force_login(other)
        self.assertEqual(
            self.client.get(
                reverse('document_detail', args=[document.id])
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.get(
                reverse('view_document', args=[document.id])
            ).status_code,
            404,
        )


class ListingTests(TestCase):
    def setUp(self):
        self.owner = make_user('owner')
        self.viewer = make_user('viewer')
        self.owned = make_document(self.owner, title='Owned Document')
        self.other = make_document(self.viewer, title='Not Mine')

    def test_my_documents_lists_only_owned_documents(self):
        self.client.force_login(self.owner)
        response = self.client.get(reverse('my_documents'))
        self.assertContains(response, 'Owned Document')
        self.assertNotContains(response, 'Not Mine')

    def test_shared_documents_lists_grants(self):
        grant(self.other, self.owner, DocumentShare.Permission.VIEW)
        self.client.force_login(self.owner)
        response = self.client.get(reverse('shared_documents'))
        self.assertContains(response, 'Not Mine')
        self.assertContains(response, 'view')

    def test_shared_page_empty_state(self):
        self.client.force_login(self.owner)
        response = self.client.get(reverse('shared_documents'))
        self.assertContains(response, 'Nothing has been shared with you yet.')
