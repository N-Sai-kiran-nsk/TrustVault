"""G5 — the audit trail is complete, append-only and tamper-evident."""

from unittest.mock import patch

from django.contrib.admin.sites import AdminSite
from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.db.models.deletion import ProtectedError
from django.test import TestCase
from django.urls import reverse

from audit.admin import AuditLogAdmin
from audit.models import AuditAction, AuditLog, GENESIS_HASH
from audit.services import record, verify_chain
from documents.models import Document, DocumentShare

from .base import grant, make_document, make_user


class AuditTrailTests(TestCase):
    def setUp(self):
        self.owner = make_user('owner')
        self.viewer = make_user('viewer')
        self.stranger = make_user('stranger')
        self.document = make_document(self.owner, title='Merger Docs')

    def test_login_writes_exactly_one_entry(self):
        response = self.client.post(
            reverse('login'),
            {'username': 'owner', 'password': 'Passw0rd!123'},
        )
        self.assertEqual(response.status_code, 302)

        entries = AuditLog.objects.filter(action=AuditAction.LOGIN)
        self.assertEqual(entries.count(), 1)
        entry = entries.get()
        self.assertEqual(entry.actor, self.owner)
        self.assertEqual(entry.actor_username, 'owner')
        self.assertIsNotNone(entry.timestamp)

    def test_failed_login_is_recorded(self):
        self.client.post(
            reverse('login'),
            {'username': 'owner', 'password': 'wrong'},
        )
        entries = AuditLog.objects.filter(action=AuditAction.LOGIN_FAILED)
        self.assertEqual(entries.count(), 1)
        self.assertIsNone(entries.get().actor)

    @patch('documents.storage.upload_bytes')
    def test_upload_writes_exactly_one_entry(self, upload):
        self.client.force_login(self.owner)
        uploaded = SimpleUploadedFile(
            'merger.pdf',
            b'%PDF-1.4\ncontract',
            content_type='application/pdf',
        )

        response = self.client.post(
            reverse('upload_document'),
            {'title': 'Merger', 'file': uploaded},
        )
        self.assertEqual(response.status_code, 302)
        upload.assert_called_once()

        self.assertEqual(Document.objects.filter(title='Merger').count(), 1)
        document = Document.objects.get(title='Merger')
        entries = AuditLog.objects.filter(action=AuditAction.UPLOAD)
        self.assertEqual(entries.count(), 1)
        entry = entries.get()
        self.assertEqual(entry.actor, self.owner)
        self.assertEqual(entry.document, document)
        self.assertEqual(entry.document_title, 'Merger')
        self.assertEqual(entry.prev_hash, GENESIS_HASH)

    def test_share_and_revoke_write_one_entry_each(self):
        self.client.force_login(self.owner)

        self.client.post(
            reverse('share_document', args=[self.document.id]),
            {'username': 'viewer', 'permission': 'view'},
        )
        share_entries = AuditLog.objects.filter(action=AuditAction.SHARE)
        self.assertEqual(share_entries.count(), 1)
        self.assertEqual(share_entries.get().target_username, 'viewer')
        self.assertEqual(share_entries.get().metadata['permission'], 'view')

        self.client.post(
            reverse('revoke_document', args=[self.document.id]),
            {'user_id': self.viewer.id},
        )
        revoke_entries = AuditLog.objects.filter(action=AuditAction.REVOKE)
        self.assertEqual(revoke_entries.count(), 1)
        self.assertEqual(revoke_entries.get().target_username, 'viewer')

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 data')
    def test_view_and_download_write_one_entry_each(self, download):
        grant(self.document, self.viewer, DocumentShare.Permission.DOWNLOAD)
        self.client.force_login(self.viewer)

        self.client.get(reverse('view_document', args=[self.document.id]))
        self.client.get(reverse('download_document', args=[self.document.id]))

        view_entries = AuditLog.objects.filter(action=AuditAction.VIEW)
        download_entries = AuditLog.objects.filter(action=AuditAction.DOWNLOAD)
        self.assertEqual(view_entries.count(), 1)
        self.assertEqual(download_entries.count(), 1)
        self.assertEqual(view_entries.get().actor, self.viewer)
        self.assertEqual(download_entries.get().document, self.document)

    def test_denied_access_is_recorded(self):
        self.client.force_login(self.stranger)
        self.client.get(reverse('view_document', args=[self.document.id]))

        entries = AuditLog.objects.filter(action=AuditAction.ACCESS_DENIED)
        self.assertEqual(entries.count(), 1)
        self.assertEqual(entries.get().actor, self.stranger)
        self.assertEqual(entries.get().document, self.document)

    def test_chain_links_and_verifies(self):
        record(
            action=AuditAction.UPLOAD,
            actor=self.owner,
            document=self.document,
        )
        record(
            action=AuditAction.SHARE,
            actor=self.owner,
            document=self.document,
            target_user=self.viewer,
        )
        record(
            action=AuditAction.VIEW,
            actor=self.viewer,
            document=self.document,
        )

        entries = list(AuditLog.objects.order_by('id'))
        self.assertEqual(entries[0].prev_hash, GENESIS_HASH)
        self.assertEqual(entries[1].prev_hash, entries[0].entry_hash)
        self.assertEqual(entries[2].prev_hash, entries[1].entry_hash)

        ok, broken = verify_chain()
        self.assertTrue(ok)
        self.assertIsNone(broken)

    def test_tampering_with_a_field_is_detected(self):
        record(action=AuditAction.UPLOAD, actor=self.owner, document=self.document)
        middle = record(
            action=AuditAction.SHARE,
            actor=self.owner,
            document=self.document,
            target_user=self.viewer,
        )
        record(action=AuditAction.VIEW, actor=self.viewer, document=self.document)

        # Bypass the ORM guards the way a direct database edit would.
        with connection.cursor() as cursor:
            cursor.execute(
                'UPDATE audit_auditlog SET document_title = %s WHERE id = %s',
                ['Cover-up', middle.pk],
            )

        ok, broken = verify_chain()
        self.assertFalse(ok)
        self.assertEqual(broken, middle.pk)

    def test_tampering_with_prev_hash_is_detected(self):
        record(action=AuditAction.UPLOAD, actor=self.owner, document=self.document)
        second = record(
            action=AuditAction.VIEW, actor=self.viewer, document=self.document
        )

        with connection.cursor() as cursor:
            cursor.execute(
                'UPDATE audit_auditlog SET prev_hash = %s WHERE id = %s',
                ['f' * 64, second.pk],
            )

        ok, broken = verify_chain()
        self.assertFalse(ok)
        self.assertEqual(broken, second.pk)

    def test_entries_cannot_be_updated_through_model(self):
        entry = record(
            action=AuditAction.UPLOAD, actor=self.owner, document=self.document
        )
        entry.document_title = 'changed'
        with self.assertRaises(ValueError):
            entry.save()

    def test_entries_cannot_be_deleted_through_model(self):
        entry = record(
            action=AuditAction.UPLOAD, actor=self.owner, document=self.document
        )
        with self.assertRaises(ValueError):
            entry.delete()
        self.assertTrue(AuditLog.objects.filter(pk=entry.pk).exists())

    def test_queryset_bulk_mutations_are_blocked(self):
        entry = record(
            action=AuditAction.UPLOAD, actor=self.owner, document=self.document
        )

        with self.assertRaises(ValueError):
            AuditLog.objects.filter(pk=entry.pk).update(
                document_title='changed'
            )
        with self.assertRaises(ValueError):
            AuditLog.objects.filter(pk=entry.pk).delete()
        with self.assertRaises(ValueError):
            AuditLog.objects.create(
                action=AuditAction.VIEW,
                actor=self.owner,
                document=self.document,
                prev_hash=entry.entry_hash,
            )

        self.assertTrue(AuditLog.objects.filter(pk=entry.pk).exists())
        ok, broken = verify_chain()
        self.assertTrue(ok, f'chain broken at {broken}')

    def test_user_with_audit_history_cannot_be_deleted(self):
        record(
            action=AuditAction.SHARE,
            actor=self.owner,
            document=self.document,
            target_user=self.viewer,
        )

        with self.assertRaises(ProtectedError):
            self.owner.delete()
        with self.assertRaises(ProtectedError):
            self.viewer.delete()

        self.assertTrue(User.objects.filter(pk=self.owner.pk).exists())
        self.assertTrue(User.objects.filter(pk=self.viewer.pk).exists())

    def test_admin_exposes_audit_as_read_only(self):
        admin_view = AuditLogAdmin(AuditLog, AdminSite())
        self.assertFalse(admin_view.has_add_permission(request=None))
        self.assertFalse(admin_view.has_change_permission(request=None))
        self.assertFalse(admin_view.has_delete_permission(request=None))

    def test_audit_page_is_scoped_to_owner(self):
        other_owner = make_user('other')
        other_document = make_document(other_owner, title='Other Secret')

        record(action=AuditAction.UPLOAD, actor=self.owner, document=self.document)
        record(
            action=AuditAction.UPLOAD,
            actor=other_owner,
            document=other_document,
        )

        self.client.force_login(self.owner)
        response = self.client.get(reverse('audit_logs'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Merger Docs')
        self.assertNotContains(response, 'Other Secret')

    def test_staff_audit_page_shows_everything(self):
        other_owner = make_user('other')
        other_document = make_document(other_owner, title='Other Secret')
        record(action=AuditAction.UPLOAD, actor=self.owner, document=self.document)
        record(
            action=AuditAction.UPLOAD,
            actor=other_owner,
            document=other_document,
        )

        admin = make_user('admin', is_staff=True)
        self.client.force_login(admin)
        response = self.client.get(reverse('audit_logs'))
        self.assertContains(response, 'Merger Docs')
        self.assertContains(response, 'Other Secret')


class FullFlowAuditTests(TestCase):
    """End-to-end: every action writes exactly one correct entry."""

    @patch('documents.storage.download_bytes', return_value=b'%PDF-1.4 data')
    @patch('documents.storage.delete_bytes')
    @patch('documents.storage.upload_bytes')
    def test_full_lifecycle_has_exactly_one_entry_per_action(
        self, upload, delete, download
    ):
        owner = make_user('owner')
        viewer = make_user('viewer')

        self.client.post(
            reverse('login'),
            {'username': 'owner', 'password': 'Passw0rd!123'},
        )

        uploaded = SimpleUploadedFile(
            'lifecycle.pdf',
            b'%PDF-1.4 lifecycle',
            content_type='application/pdf',
        )
        self.client.post(
            reverse('upload_document'),
            {'title': 'Lifecycle', 'file': uploaded},
        )
        document = Document.objects.get()

        self.client.post(
            reverse('share_document', args=[document.id]),
            {'username': 'viewer', 'permission': 'download'},
        )

        self.client.force_login(viewer)
        self.client.get(reverse('view_document', args=[document.id]))
        self.client.get(reverse('download_document', args=[document.id]))

        self.client.force_login(owner)
        self.client.post(
            reverse('revoke_document', args=[document.id]),
            {'user_id': viewer.id},
        )
        self.client.post(reverse('delete_document', args=[document.id]))

        expected = {
            AuditAction.LOGIN: 1,
            AuditAction.UPLOAD: 1,
            AuditAction.SHARE: 1,
            AuditAction.VIEW: 1,
            AuditAction.DOWNLOAD: 1,
            AuditAction.REVOKE: 1,
            AuditAction.DELETE: 1,
        }
        for action, count in expected.items():
            self.assertEqual(
                AuditLog.objects.filter(action=action).count(),
                count,
                f'{action} should have exactly {count} entry',
            )

        ok, broken = verify_chain()
        self.assertTrue(ok, f'chain broken at {broken}')
