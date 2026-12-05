"""Smoke tests: every user-facing page renders without a template error."""

from django.test import TestCase
from django.urls import reverse

from documents.models import DocumentShare

from .base import grant, make_document, make_user


class PageSmokeTests(TestCase):
    def setUp(self):
        self.owner = make_user('owner')
        self.viewer = make_user('viewer')
        self.admin = make_user('admin', is_staff=True)
        self.document = make_document(self.owner, title='Visible Doc')
        grant(self.document, self.viewer, DocumentShare.Permission.VIEW)

    def test_owner_pages_render(self):
        self.client.force_login(self.owner)
        names = (
            'dashboard',
            'my_documents',
            'shared_documents',
            'upload_document',
            'audit_logs',
        )
        for name in names:
            response = self.client.get(reverse(name))
            self.assertEqual(response.status_code, 200, name)

        response = self.client.get(
            reverse('document_detail', args=[self.document.id])
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Share this document')
        self.assertContains(response, 'Visible Doc')

    def test_viewer_detail_hides_owner_controls(self):
        self.client.force_login(self.viewer)
        response = self.client.get(
            reverse('document_detail', args=[self.document.id])
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Your access')
        self.assertNotContains(response, 'Share this document')
        self.assertNotContains(response, 'Danger zone')

    def test_health_endpoint(self):
        response = self.client.get(reverse('health'))
        self.assertEqual(response.status_code, 200)
        self.assertJSONEqual(response.content, {'status': 'ok'})

    def test_admin_can_open_django_admin_login(self):
        response = self.client.get('/admin/', follow=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn('/admin/login/', response['Location'])
