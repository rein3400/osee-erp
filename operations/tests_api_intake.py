"""Tests for Phase 3 signed registration intake API, Owner key UI, and osgli wire contract."""

import json
from pathlib import Path
import time

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.test import TestCase, override_settings
from django.urls import reverse

from core.models import AuditEvent, DomainEvent, Membership, Organization
from finance.models import BankTransaction, Invoice, Journal, Party, Product
from operations import api_intake, intake, services as ops_services
from operations.models import IntakeBatch, IntakeIntegrationKey

User = get_user_model()
TEST_OTP_KEY = Fernet.generate_key().decode("ascii")


@override_settings(OTP_ENCRYPTION_KEY=TEST_OTP_KEY)
class RegistrationIntakeApiTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="OSEE API Org")
        self.other_org = Organization.objects.create(name="Other Org")
        self.owner = User.objects.create_user(
            username="api-owner", password="StrongPassword123!"
        )
        self.finance = User.objects.create_user(
            username="api-finance", password="StrongPassword123!"
        )
        self.ops = User.objects.create_user(
            username="api-ops", password="StrongPassword123!"
        )
        self.other_owner = User.objects.create_user(
            username="other-owner", password="StrongPassword123!"
        )
        Membership.objects.create(organization=self.org, user=self.owner, role="owner")
        Membership.objects.create(organization=self.org, user=self.finance, role="finance")
        Membership.objects.create(organization=self.org, user=self.ops, role="operations")
        Membership.objects.create(
            organization=self.other_org, user=self.other_owner, role="owner"
        )
        self.key, self.raw_secret = api_intake.create_integration_key(
            organization=self.org,
            actor=self.owner,
            name="OSGLI iBT Production",
            source="osgli-ibt",
        )
        self.url = reverse("api_intake_registrations")

    def _signed_post(
        self,
        payload_dict,
        *,
        key_id=None,
        secret=None,
        idempotency_key="osgli:ORDER-2026-001",
        timestamp=None,
        raw_body=None,
    ):
        body = (
            raw_body
            if raw_body is not None
            else json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")
        )
        ts = int(time.time()) if timestamp is None else int(timestamp)
        sig = api_intake.compute_signature(
            secret=self.raw_secret if secret is None else secret,
            timestamp=ts,
            idempotency_key=idempotency_key,
            raw_body=body,
        )
        return self.client.post(
            self.url,
            data=body,
            content_type="application/json",
            HTTP_X_OSEE_KEY_ID=self.key.key_id if key_id is None else key_id,
            HTTP_X_OSEE_TIMESTAMP=str(ts),
            HTTP_X_OSEE_IDEMPOTENCY_KEY=idempotency_key,
            HTTP_X_OSEE_SIGNATURE=sig,
        )

    def _sample_payload(self, merchant_ref="ORDER-2026-001", name="Budi Santoso"):
        return {
            "source": "osgli-ibt",
            "batch_reference": f"osgli-{merchant_ref}",
            "items": [
                {
                    "external_id": merchant_ref,
                    "name": name,
                    "email": "budi@example.com",
                    "phone": "081234567890",
                    "planned_date": "2026-02-20",
                    "product_code": "toefl_ibt",
                    "product_name": "TOEFL iBT Prediction",
                    "amount_idr": "150000.00",
                    "payment_method": "QRIS",
                    "payment_reference": "DEV-T12345",
                    "payment_status": "settlement",
                    "paid_at": "2026-02-10T09:00:00Z",
                }
            ],
        }

    def test_valid_signed_delivery_stages_batch_idempotently_with_zero_financial_mutation(
        self,
    ):
        payload = self._sample_payload()
        resp = self._signed_post(payload)
        self.assertEqual(resp.status_code, 201)
        data = resp.json()
        self.assertEqual(data["status"], "staged")
        self.assertEqual(data["rows"], 1)
        self.assertFalse(data["idempotent_replay"])

        batch = IntakeBatch.objects.get(pk=data["batch_id"])
        self.assertEqual(batch.organization_id, self.org.pk)
        self.assertEqual(batch.source, "osgli-ibt")
        self.assertEqual(batch.mapping["name"], "1")
        row = batch.rows.get()
        self.assertEqual(row.status, "pending")
        self.assertEqual(row.normalized["name"], "Budi Santoso")
        self.assertEqual(row.normalized["external_id"], "ORDER-2026-001")
        self.assertEqual(row.normalized["meta"]["amount_idr"], "150000.00")
        self.assertEqual(row.normalized["meta"]["payment_reference"], "DEV-T12345")

        # Hard boundary: zero financial mutations!
        self.assertEqual(Journal.objects.count(), 0)
        self.assertEqual(Invoice.objects.count(), 0)
        self.assertEqual(BankTransaction.objects.count(), 0)

        # Audit + DomainEvent recorded
        self.assertTrue(
            AuditEvent.objects.filter(
                organization=self.org, action="operations.intake.api_received"
            ).exists()
        )
        self.assertTrue(
            DomainEvent.objects.filter(
                organization=self.org, topic="operations.intake.received"
            ).exists()
        )

        # Identical replay -> 200 OK with same batch_id, no duplicate rows
        replay = self._signed_post(payload)
        self.assertEqual(replay.status_code, 200)
        self.assertEqual(replay.json()["batch_id"], batch.pk)
        self.assertTrue(replay.json()["idempotent_replay"])
        self.assertEqual(IntakeBatch.objects.count(), 1)

        # Same idempotency key with mutated payload -> 409 Conflict
        mutated = self._sample_payload(name="Nama Diubah")
        conflict = self._signed_post(mutated)
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(conflict.json()["error"], "idempotency_conflict")

        # Operator can review & accept the pre-mapped API batch directly in Operations UI
        buyer = Party.objects.create(
            organization=self.org, name="Peserta Mandiri OSGLI", kind="customer"
        )
        product = Product.objects.create(
            organization=self.org,
            code="IBT-PRED",
            name="TOEFL iBT Prediction",
            kind="ibt",
            default_price="150000.00",
        )
        order = ops_services.create_order(
            organization=self.org,
            actor=self.ops,
            reference="ORD-OSGLI-FEB",
            buyer=buyer,
            date="2026-02-10",
        )
        self.client.force_login(self.ops)
        s = self.client.session
        s["organization_id"] = self.org.pk
        s.save()
        review_page = self.client.get(reverse("operations:intake_review", args=[batch.pk]))
        self.assertEqual(review_page.status_code, 200)
        self.assertContains(review_page, "Budi Santoso")
        self.assertContains(review_page, "DEV-T12345")

        accepted = intake.accept_rows(
            organization=self.org,
            actor=self.ops,
            batch=batch,
            row_ids=[row.pk],
            order=order,
            product=product,
            expected_version=batch.version,
            reason="Cocok dengan order osgli",
            confirm_identity=True,
            reviewed_duplicates=True,
        )
        self.assertEqual(accepted["accepted"], 1)
        self.assertEqual(accepted["created"], 1)
        self.assertEqual(Journal.objects.count(), 0)

    def test_auth_security_guards_signature_timestamp_source_and_revocation(self):
        payload = self._sample_payload()

        # Missing headers -> 401
        self.assertEqual(
            self.client.post(
                self.url, data=b"{}", content_type="application/json"
            ).status_code,
            401,
        )

        # Wrong HMAC secret -> 401
        self.assertEqual(
            self._signed_post(payload, secret="wrong-secret").status_code, 401
        )

        # Unknown key_id -> 401
        self.assertEqual(
            self._signed_post(payload, key_id="osee_int_doesnotexist").status_code, 401
        )

        # Expired timestamp (>300s) -> 401
        self.assertEqual(
            self._signed_post(payload, timestamp=int(time.time()) - 400).status_code,
            401,
        )

        # Source mismatch -> 403
        spoofed = self._sample_payload()
        spoofed["source"] = "other-source"
        self.assertEqual(self._signed_post(spoofed).status_code, 403)

        # Revoked key -> 403
        api_intake.revoke_integration_key(
            organization=self.org, actor=self.owner, key=self.key
        )
        self.assertEqual(self._signed_post(payload).status_code, 403)

        # Append-only & non-reactivation enforced
        with self.assertRaises(ValidationError):
            self.key.delete()
        self.key.is_active = True
        with self.assertRaises(ValidationError):
            self.key.full_clean()

    @override_settings(OSEE_INTAKE_API_KEY_RATE_LIMIT=2, OSEE_INTAKE_API_RATE_WINDOW=60)
    def test_rate_limit_enforced_with_429(self):
        r1 = self._signed_post(
            self._sample_payload("ORD-1"), idempotency_key="osgli:ORD-1"
        )
        r2 = self._signed_post(
            self._sample_payload("ORD-2"), idempotency_key="osgli:ORD-2"
        )
        r3 = self._signed_post(
            self._sample_payload("ORD-3"), idempotency_key="osgli:ORD-3"
        )
        self.assertEqual(r1.status_code, 201)
        self.assertEqual(r2.status_code, 201)
        self.assertEqual(r3.status_code, 429)

    def test_owner_key_management_ui_and_cross_org_isolation(self):
        # Non-owner blocked from creating/revoking keys
        with self.assertRaises(PermissionDenied):
            api_intake.create_integration_key(
                organization=self.org, actor=self.finance, name="Blocked", source="web"
            )
        self.client.force_login(self.finance)
        s = self.client.session
        s["organization_id"] = self.org.pk
        s.save()
        self.assertEqual(
            self.client.get(reverse("operations:intake_keys")).status_code, 403
        )

        # Owner creates a new key via UI -> secret shown once, never stored in plaintext
        self.client.force_login(self.owner)
        s = self.client.session
        s["organization_id"] = self.org.pk
        s.save()
        resp = self.client.post(
            reverse("operations:intake_keys"),
            {"name": "Web ITP", "source": "osgli-itp"},
        )
        self.assertEqual(resp.status_code, 200)
        created_key = IntakeIntegrationKey.objects.get(name="Web ITP")
        raw_secret = resp.context["created_bundle"]["raw_secret"]
        self.assertContains(resp, raw_secret)
        self.assertNotEqual(created_key.secret_encrypted, raw_secret)
        self.assertNotIn(raw_secret, created_key.secret_encrypted)

        # Reloading GET page must NOT expose raw secret
        reload_resp = self.client.get(reverse("operations:intake_keys"))
        self.assertEqual(reload_resp.status_code, 200)
        self.assertNotContains(reload_resp, raw_secret)

        # Other org's owner cannot revoke our org's key -> 404
        self.client.force_login(self.other_owner)
        s = self.client.session
        s["organization_id"] = self.other_org.pk
        s.save()
        self.assertEqual(
            self.client.post(
                reverse("operations:intake_key_revoke", args=[created_key.pk])
            ).status_code,
            404,
        )

        # Our owner revokes -> 302 and key inactive
        self.client.force_login(self.owner)
        s = self.client.session
        s["organization_id"] = self.org.pk
        s.save()
        rev = self.client.post(
            reverse("operations:intake_key_revoke", args=[created_key.pk])
        )
        self.assertRedirects(rev, reverse("operations:intake_keys"))
        created_key.refresh_from_db()
        self.assertFalse(created_key.is_active)

    def test_osgli_php_client_wire_contract_matches_django_endpoint(self):
        """Cross-repo contract verification against D:\\Users\\stefa\\Project\\osgli."""
        osgli_root = Path(r"D:\Users\stefa\Project\osgli")
        client_php = osgli_root / "includes" / "OseeErpClient.php"
        migration_sql = osgli_root / "migrations" / "005_erp_intake_outbox.sql"
        if not client_php.exists():
            self.skipTest("Sibling osgli checkout not present in this environment.")

        php_text = client_php.read_text(encoding="utf-8")
        for expected in (
            "X-OSEE-Key-Id:",
            "X-OSEE-Timestamp:",
            "X-OSEE-Idempotency-Key:",
            "X-OSEE-Signature:",
            "hash_hmac('sha256'",
            "$timestamp . '.' . $idempotencyKey . '.' . $rawBody",
            "'sha256=' .",
            "'batch_reference'",
            "'items'",
            "'external_id'",
            "'amount_idr'",
            "'payment_reference'",
        ):
            self.assertIn(expected, php_text)

        sql_text = migration_sql.read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS erp_intake_outbox", sql_text)
        self.assertIn("UNIQUE KEY uq_erp_intake_idempotency", sql_text)
