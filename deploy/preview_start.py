"""Isolated presentation startup adapter; implemented through regression tests."""


import base64
import binascii
import os
import secrets
from pathlib import Path


def ensure_runtime_keys(root):
    root = Path(root)
    if not root.is_absolute() or root.is_symlink():
        raise ValueError('Private key directory must be an absolute non-symlink path.')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    paths = {'django': root / 'django-secret', 'otp': root / 'otp-key'}
    for kind, path in paths.items():
        if path.is_symlink():
            raise ValueError('Refusing a symlinked private key.')
        if not path.exists():
            value = (secrets.token_urlsafe(64) if kind == 'django'
                     else base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('ascii'))
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, 'w', encoding='ascii') as handle:
                    handle.write(value)
        value = path.read_text(encoding='ascii').strip()
        if kind == 'django':
            if len(value) < 50 or value.startswith('django-insecure-'):
                raise ValueError('Existing Django key is invalid; it was not replaced.')
        else:
            try:
                valid = len(base64.b64decode(value, altchars=b'-_', validate=True)) == 32
            except (ValueError, binascii.Error):
                valid = False
            if not valid:
                raise ValueError('Existing OTP key is invalid; it was not replaced.')
    return paths


def bind_database(marker, expected, connection):
    import json

    from django.db import transaction

    marker = Path(marker)
    if marker.is_symlink():
        raise ValueError('Database binding must not be a symlink.')
    tables = connection.introspection.table_names()
    if marker.exists():
        binding = json.loads(marker.read_text(encoding='utf-8'))
        if (not isinstance(binding, dict) or binding.get('identity') != expected
                or not isinstance(binding.get('token'), str) or not binding['token']):
            raise ValueError('Database identity does not match this preview.')
        if 'preview_database_binding' not in tables:
            raise ValueError('Refusing a database without its persisted preview binding.')
        with connection.cursor() as cursor:
            cursor.execute('SELECT identity, token FROM preview_database_binding')
            rows = cursor.fetchall()
        if rows != [(json.dumps(expected, sort_keys=True), binding['token'])]:
            raise ValueError('Database binding does not match the local preview binding.')
        return False
    if tables:
        raise ValueError('Refusing an unbound database that already contains tables.')
    binding = {'identity': expected, 'token': secrets.token_hex(32)}
    # Only a genuinely empty database may acquire an identity. A partial startup
    # fails closed rather than adopting an existing database on the next run.
    with transaction.atomic(using=connection.alias):
        with connection.cursor() as cursor:
            cursor.execute('CREATE TABLE preview_database_binding ('
                           'id INTEGER PRIMARY KEY CHECK (id = 1), '
                           'identity TEXT NOT NULL, token TEXT NOT NULL)')
            cursor.execute('INSERT INTO preview_database_binding (id, identity, token) '
                           'VALUES (1, %s, %s)',
                           [json.dumps(expected, sort_keys=True), binding['token']])
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(binding, handle, sort_keys=True)
    return True


def proxy_address(addresses):
    import ipaddress

    peers = {str(ipaddress.IPv4Address(address)) for address in addresses}
    if len(peers) != 1:
        raise ValueError('Exactly one resolved Coolify proxy peer is required.')
    return peers.pop()


def provision_preview(passwords):
    from io import StringIO

    from django.contrib.auth import get_user_model
    from django.contrib.auth.password_validation import validate_password
    from django.core.management import call_command
    from django.db import transaction
    from django.test.utils import override_settings

    from core.models import Membership, Organization
    from core.workspaces import real_import_exists

    expected = {'preview-owner': 'owner', 'preview-reviewer': 'reviewer'}
    if set(passwords) != set(expected):
        raise ValueError('Exactly the two presentation identities are required.')
    with transaction.atomic():
        if Organization.objects.filter(is_demo=False).exists() or real_import_exists():
            raise ValueError('Refusing to seed a database containing company data.')
        users = get_user_model()
        for username in expected:
            if not users.objects.filter(username=username).exists():
                validate_password(passwords[username], users(username=username))
        # No HTTP server exists during bootstrap. Restore all public flags before serving.
        with override_settings(DEBUG=True, DEMO_MODE=True, LOCAL_SETUP_ENABLED=False):
            call_command('seed_demo', stdout=StringIO())
        membership = Membership.objects.get(user__username='osee_demo', organization__is_demo=True)
        org = membership.organization
        for username, role in expected.items():
            user, created = users.objects.get_or_create(username=username)
            if created:
                user.set_password(passwords[username])
                user.save(update_fields=['password'])
                Membership.objects.create(user=user, organization=org, role=role)
            elif not Membership.all_objects.filter(user=user, organization=org).exists():
                raise ValueError('Existing presentation identity belongs to another scope.')
        return {'organization_id': org.pk, 'accounts': list(expected)}


if __name__ == '__main__':
    import json
    import socket
    import sys
    import time
    from urllib.parse import urlsplit

    if os.environ.get('OSEE_PREVIEW_ONLY') != '1':
        raise RuntimeError('This entrypoint requires OSEE_PREVIEW_ONLY=1.')
    required = {'DJANGO_READ_DOT_ENV': '0', 'DJANGO_DEBUG': '0',
                'OSEE_DEMO_MODE': '0', 'OSEE_LOCAL_SETUP': '0', 'OSEE_MFA_REQUIRED': '1',
                'POSTGRES_HOST': 'db', 'POSTGRES_DB': 'osee_preview',
                'POSTGRES_USER': 'osee_preview'}
    if any(os.environ.get(key) != value for key, value in required.items()):
        raise RuntimeError('Preview production flags or database identity are not explicit.')
    origin = os.environ.get('PREVIEW_PUBLIC_ORIGIN', '')
    url = urlsplit(origin)
    if (url.scheme != 'https' or not url.hostname or url.port not in (None, 443)
            or url.path not in ('', '/') or url.username or url.password or url.query or url.fragment
            or os.environ.get('DJANGO_ALLOWED_HOSTS') != url.hostname
            or os.environ.get('DJANGO_CSRF_TRUSTED_ORIGINS') != origin):
        raise RuntimeError('Preview requires one consistent explicit HTTPS origin.')
    instance = os.environ.get('PREVIEW_INSTANCE_ID', '')
    if not instance or len(instance) > 100:
        raise RuntimeError('A dedicated preview instance identity is required.')
    private = Path('/app/private')
    keys = ensure_runtime_keys(private / 'keys')
    os.environ['DJANGO_SECRET_KEY_FILE'] = str(keys['django'])
    os.environ['OTP_ENCRYPTION_KEY_FILE'] = str(keys['otp'])
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
    for attempt in range(60):
        try:
            addresses = [r[4][0] for r in socket.getaddrinfo('coolify-proxy', None, socket.AF_INET)]
            os.environ['OSEE_TRUSTED_PROXY_IP'] = proxy_address(addresses)
            break
        except socket.gaierror:
            if attempt == 59:
                raise RuntimeError('The Coolify proxy did not join this service network.') from None
            time.sleep(2)

    import django
    django.setup()
    from django.conf import settings
    from django.core.management import call_command
    from django.db import connection

    if connection.vendor != 'postgresql':
        raise RuntimeError('Preview runtime must use its dedicated PostgreSQL service.')
    bind_database(private / 'preview-binding.json',
                  {'instance': instance, 'host': 'db', 'database': 'osee_preview'},
                  connection)
    call_command('migrate', interactive=False, verbosity=1)
    result = provision_preview({
        'preview-owner': os.environ['PREVIEW_OWNER_PASSWORD'],
        'preview-reviewer': os.environ['PREVIEW_REVIEWER_PASSWORD'],
    })
    if settings.DEBUG or settings.DEMO_MODE or settings.LOCAL_SETUP_ENABLED or not settings.MFA_REQUIRED:
        raise RuntimeError('Public authentication and production flags were not preserved.')
    print('PREVIEW_BOOTSTRAP_READY ' + json.dumps(result), flush=True)
    os.execv(sys.executable, [sys.executable, str(Path(__file__).parent / 'serve.py')])

