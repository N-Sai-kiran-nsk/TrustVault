"""Smoke tests: every user-facing page renders without a template error."""

from django.core.exceptions import PermissionDenied
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse

from accounts.forms import RegistrationForm
from config.views import csrf_failure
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
            'trusted_contacts',
            'recovery_approvals',
        )
        for name in names:
            response = self.client.get(reverse(name))
            self.assertEqual(response.status_code, 200, name)
            self.assertContains(response, 'Skip to main content')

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

    def test_registration_form_accessibility_and_autocomplete(self):
        form = RegistrationForm(data={
            'username': 'newuser',
            'email': 'invalid-email',
            'password1': 'short',
            'password2': 'mismatch',
        })
        self.assertFalse(form.is_valid())
        self.assertEqual(form.fields['username'].widget.attrs.get('autocomplete'), 'username')
        self.assertEqual(form.fields['email'].widget.attrs.get('autocomplete'), 'email')
        self.assertEqual(form.fields['password1'].widget.attrs.get('autocomplete'), 'new-password')
        self.assertEqual(form.fields['password2'].widget.attrs.get('autocomplete'), 'new-password')
        self.assertIn('id_email-errors', form.fields['email'].widget.attrs.get('aria-describedby', ''))
        self.assertEqual(form.fields['email'].widget.attrs.get('aria-invalid'), 'true')

        response = self.client.get(reverse('register'))
        self.assertContains(response, 'autocomplete="email"')
        self.assertContains(response, 'id="id_username-errors"')

    @override_settings(DEBUG=False, ALLOWED_HOSTS=['testserver'])
    def test_branded_error_pages_render(self):
        self.client.force_login(self.owner)
        resp_404 = self.client.get('/does-not-exist/')
        self.assertEqual(resp_404.status_code, 404)
        self.assertContains(resp_404, 'Page not found', status_code=404)
        self.assertContains(resp_404, 'Back to dashboard', status_code=404)

        from django.views.defaults import permission_denied, server_error
        factory = RequestFactory()
        req = factory.get('/forbidden/')
        req.user = self.owner
        resp_403 = permission_denied(req, PermissionDenied())
        self.assertEqual(resp_403.status_code, 403)
        self.assertIn(b'Access denied', resp_403.content)

        resp_csrf = csrf_failure(req, reason='CSRF missing')
        self.assertEqual(resp_csrf.status_code, 403)
        self.assertIn(b'Access denied', resp_csrf.content)

        resp_500 = server_error(req)
        self.assertEqual(resp_500.status_code, 500)
        self.assertIn(b'Something went wrong', resp_500.content)
