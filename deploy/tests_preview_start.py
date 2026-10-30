"""Preview bootstrap regressions. All identities and passwords here are fixtures."""
import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from deploy.preview_start import ensure_runtime_keys, provision_preview, bind_database, proxy_address


class EntrypointTests(unittest.TestCase):
    def test_startup_requires_explicit_preview_optin(self):
        import subprocess
        import sys
        result = subprocess.run(
            [sys.executable, '-m', 'deploy.preview_start'],
            env={**os.environ, 'OSEE_PREVIEW_ONLY': '0'},
            capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('OSEE_PREVIEW_ONLY=1', result.stderr)


class BindingTests(unittest.TestCase):
    expected = {'instance': 'test-owned-preview', 'host': 'db', 'database': 'osee_preview'}

    def setUp(self):
        from django.db import connections
        self.alias = 'preview_binding_test'
        connections.databases[self.alias] = {
            **connections['default'].settings_dict,
            'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:',
        }
        self.db = connections[self.alias]
        self.db.ensure_connection()
        self.addCleanup(self.close_database)

    def close_database(self):
        from django.db import connections
        self.db.close()
        del connections[self.alias]
        del connections.databases[self.alias]

    def snapshot(self):
        return list(self.db.connection.iterdump())

    def test_empty_database_can_be_bound_and_resumed(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / 'binding.json'
            self.assertTrue(bind_database(marker, self.expected, self.db))
            self.assertEqual(json.loads(marker.read_text())['identity'], self.expected)
            with self.db.cursor() as cursor:
                cursor.execute('CREATE TABLE django_migrations (id INTEGER)')
            before = marker.read_bytes(), self.snapshot()
            self.assertFalse(bind_database(marker, self.expected, self.db))
            self.assertEqual((marker.read_bytes(), self.snapshot()), before)

    def test_nonempty_unbound_database_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / 'binding.json'
            with self.db.cursor() as cursor:
                cursor.execute('CREATE TABLE company_control (id INTEGER)')
            before = self.snapshot()
            with self.assertRaises(ValueError):
                bind_database(marker, self.expected, self.db)
            self.assertFalse(marker.exists())
            self.assertEqual(self.snapshot(), before)

    def test_existing_binding_cannot_be_retargeted(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / 'binding.json'
            marker.write_text(json.dumps(self.expected))
            with self.assertRaises(ValueError):
                bind_database(marker, {**self.expected, 'database': 'other'}, self.db)
            self.assertEqual(json.loads(marker.read_text()), self.expected)

    def test_retained_local_marker_refuses_unknown_nonempty_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / 'binding.json'
            # The valid pre-fix local marker must never authorize another volume.
            marker.write_text(json.dumps(self.expected))
            with self.db.cursor() as cursor:
                cursor.execute('CREATE TABLE company_control (id INTEGER)')
                cursor.execute('INSERT INTO company_control VALUES (1)')
            before = marker.read_bytes(), self.snapshot()
            with self.assertRaises(ValueError):
                bind_database(marker, self.expected, self.db)
            self.assertEqual((marker.read_bytes(), self.snapshot()), before)

    def test_actual_binding_rejects_replaced_or_changed_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / 'binding.json'
            bind_database(marker, self.expected, self.db)
            with self.db.cursor() as cursor:
                cursor.execute("UPDATE preview_database_binding SET identity = 'different'")
            before = marker.read_bytes(), self.snapshot()
            with self.assertRaises(ValueError):
                bind_database(marker, self.expected, self.db)
            self.assertEqual((marker.read_bytes(), self.snapshot()), before)
            with self.db.cursor() as cursor:
                cursor.execute('DROP TABLE preview_database_binding')
                cursor.execute('CREATE TABLE company_control (id INTEGER)')
            before = marker.read_bytes(), self.snapshot()
            with self.assertRaises(ValueError):
                bind_database(marker, self.expected, self.db)
            self.assertEqual((marker.read_bytes(), self.snapshot()), before)

    def test_main_refuses_retained_marker_before_migrate_or_seed(self):
        import runpy
        with tempfile.TemporaryDirectory() as tmp:
            private = Path(tmp)
            marker = private / 'preview-binding.json'
            bind_database(marker, self.expected, self.db)
            with self.db.cursor() as cursor:
                cursor.execute('DROP TABLE preview_database_binding')
                cursor.execute('CREATE TABLE company_control (id INTEGER)')
            before = self.snapshot()
            env = {
                'OSEE_PREVIEW_ONLY': '1', 'DJANGO_READ_DOT_ENV': '0',
                'DJANGO_DEBUG': '0', 'OSEE_DEMO_MODE': '0', 'OSEE_LOCAL_SETUP': '0',
                'OSEE_MFA_REQUIRED': '1', 'POSTGRES_HOST': 'db',
                'POSTGRES_DB': 'osee_preview', 'POSTGRES_USER': 'osee_preview',
                'PREVIEW_INSTANCE_ID': self.expected['instance'],
                'PREVIEW_PUBLIC_ORIGIN': 'https://preview.example.invalid',
                'DJANGO_ALLOWED_HOSTS': 'preview.example.invalid',
                'DJANGO_CSRF_TRUSTED_ORIGINS': 'https://preview.example.invalid',
            }
            real_path = Path
            with (patch.dict(os.environ, env),
                  patch('pathlib.Path', side_effect=lambda p: private if p == '/app/private' else real_path(p)),
                  patch('socket.getaddrinfo', return_value=[(None, None, None, None, ('172.31.0.4', 0))]),
                  patch('django.setup'), patch('django.db.connection', self.db),
                  patch.object(self.db, 'vendor', 'postgresql'),
                  patch('django.core.management.call_command') as commands):
                with self.assertRaises(ValueError):
                    runpy.run_module('deploy.preview_start', run_name='__main__')
                commands.assert_not_called()
            self.assertEqual(self.snapshot(), before)

    def test_one_proxy_peer_is_accepted(self):
        self.assertEqual(proxy_address(['172.31.0.4', '172.31.0.4']), '172.31.0.4')

    def test_ambiguous_proxy_is_refused(self):
        with self.assertRaises(ValueError):
            proxy_address(['172.31.0.4', '172.31.0.5'])

    def test_wildcard_proxy_is_refused(self):
        with self.assertRaises(ValueError):
            proxy_address(['*'])


class KeyTests(unittest.TestCase):
    def test_new_keys_are_valid_and_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'keys'
            result = ensure_runtime_keys(root)
            self.assertIsInstance(result, dict)
            self.assertGreaterEqual(len(result['django'].read_text()), 50)
            self.assertEqual(len(base64.urlsafe_b64decode(result['otp'].read_bytes())), 32)
            before = {k: p.read_bytes() for k, p in result.items()}
            again = ensure_runtime_keys(root)
            self.assertEqual(before, {k: p.read_bytes() for k, p in again.items()})

    def test_corrupt_existing_key_is_not_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'django-secret').write_text('bad')
            with self.assertRaises(ValueError):
                ensure_runtime_keys(root)
            self.assertEqual((root / 'django-secret').read_text(), 'bad')

    def test_invalid_otp_key_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'django-secret').write_text('a' * 64)
            (root / 'otp-key').write_text('invalid')
            with self.assertRaises(ValueError):
                ensure_runtime_keys(root)
            self.assertEqual((root / 'otp-key').read_text(), 'invalid')

    def test_symlink_boundary_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(Path, 'is_symlink', return_value=True):
                with self.assertRaises(ValueError):
                    ensure_runtime_keys(root)
            self.assertEqual(list(root.iterdir()), [])


@override_settings(OPENROUTER_API_KEY='', DIRECTOR_OPENROUTER_API_KEY='',
                   MARKETING_OPENROUTER_API_KEY='')
class ProvisionTests(TestCase):
    passwords = {'preview-owner': 'Fixture-Only-Owner!728451',
                 'preview-reviewer': 'Fixture-Only-Reviewer!728451'}

    def test_provisions_synthetic_accounts_with_production_flags_restored(self):
        from django.conf import settings
        from core.models import Membership, Organization
        from finance.models import Invoice
        with override_settings(DEBUG=False, DEMO_MODE=False, LOCAL_SETUP_ENABLED=False):
            result = provision_preview(self.passwords)
            self.assertIsInstance(result, dict)
            self.assertFalse(settings.DEBUG)
            self.assertFalse(settings.DEMO_MODE)
            self.assertFalse(settings.LOCAL_SETUP_ENABLED)
        self.assertFalse(Organization.objects.filter(is_demo=False).exists())
        org = Organization.objects.get(pk=result['organization_id'], is_demo=True)
        self.assertGreater(Invoice.objects.filter(organization=org).count(), 0)
        for name, role in [('preview-owner', 'owner'), ('preview-reviewer', 'reviewer')]:
            user = get_user_model().objects.get(username=name)
            self.assertTrue(user.check_password(self.passwords[name]))
            self.assertTrue(Membership.objects.filter(organization=org, user=user, role=role).exists())

    def test_refuses_non_demo_company_without_mutation(self):
        from core.models import Organization
        org = Organization.objects.create(name='Existing company control', is_demo=False)
        before_users = get_user_model().objects.count()
        with self.assertRaises(ValueError):
            provision_preview(self.passwords)
        self.assertEqual(get_user_model().objects.count(), before_users)
        self.assertEqual(list(Organization.objects.values_list('pk', flat=True)), [org.pk])

    def test_restart_does_not_reset_password_or_duplicate_fixture(self):
        from core.models import Membership, Organization
        from finance.models import Invoice
        first = provision_preview(self.passwords)
        self.assertIsInstance(first, dict)
        user = get_user_model().objects.get(username='preview-owner')
        user.set_password('Fixture-Changed-By-Owner!854293')
        user.save(update_fields=['password'])
        before = (get_user_model().objects.count(), Membership.all_objects.count(),
                  Organization.objects.count(), Invoice.objects.count())
        second = provision_preview(self.passwords)
        self.assertEqual(first['organization_id'], second['organization_id'])
        self.assertEqual(before, (get_user_model().objects.count(), Membership.all_objects.count(),
                                 Organization.objects.count(), Invoice.objects.count()))
        user.refresh_from_db()
        self.assertTrue(user.check_password('Fixture-Changed-By-Owner!854293'))
