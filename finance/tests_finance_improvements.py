"""Regression tests for Phase 1 Finance improvements (FIN-01, FIN-02, FIN-03, FIN-06, bank interest)."""

from datetime import date
from decimal import Decimal

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from core.models import AuditEvent, DomainEvent, Membership, Organization
from finance import reporting, services
from finance.models import (
    BankAccount,
    BankTransaction,
    Bill,
    Journal,
    JournalLine,
    Party,
    PriceVersion,
    Product,
)

User = get_user_model()


class FinanceImprovementsTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="OSEE Test PT")
        self.owner = User.objects.create_user(username="imp-owner", password="StrongPassword123!")
        self.finance = User.objects.create_user(username="imp-fin", password="StrongPassword123!")
        Membership.objects.create(organization=self.org, user=self.owner, role="owner")
        Membership.objects.create(organization=self.org, user=self.finance, role="finance")
        self.customer = Party.objects.create(
            organization=self.org, name="Mitra Alpha", kind="customer"
        )
        self.supplier = Party.objects.create(
            organization=self.org, name="Vendor Beta", kind="supplier"
        )
        self.product = Product.objects.create(
            organization=self.org,
            code="IBT-01",
            name="TOEFL iBT",
            kind="ibt",
            default_price=Decimal("250000.00"),
        )
        PriceVersion.objects.create(
            organization=self.org,
            product=self.product,
            kind="selling",
            amount=Decimal("250000.00"),
            effective_from=date(2026, 1, 1),
        )
        self.account = BankAccount.objects.create(
            organization=self.org,
            name="BNI Operasional",
            account_number="1234564671",
        )

    def _bank_line(self, *, day, ref, desc, amount):
        return BankTransaction.objects.create(
            organization=self.org,
            account=self.account,
            date=day,
            reference=ref,
            description=desc,
            amount=Decimal(str(amount)),
        )

    def test_fin01_dashboard_unmatched_query_count_is_constant_and_keeps_historical_backlog(self):
        # 1 prior-month unmatched + 5 current-month unmatched + 1 future-month unmatched
        self._bank_line(day=date(2026, 1, 15), ref="PRIOR-1", desc="Prior backlog", amount="100000")
        for idx in range(5):
            self._bank_line(
                day=date(2026, 2, 1 + idx),
                ref=f"CURR-{idx}",
                desc=f"Current {idx}",
                amount="50000",
            )
        self._bank_line(day=date(2026, 3, 5), ref="FUTURE-1", desc="Future txn", amount="20000")

        self.client.force_login(self.owner)
        session = self.client.session
        session["organization_id"] = self.org.pk
        session.save()

        with CaptureQueriesContext(connection) as small_ctx:
            resp_small = self.client.get(reverse("dashboard") + "?period=2026-02")
        self.assertEqual(resp_small.status_code, 200)
        # Prior month (1) + current month (5) = 6; future month excluded
        self.assertEqual(resp_small.context["dashboard"]["unmatched_count"], 6)
        self.assertEqual(
            resp_small.context["dashboard"]["bank_balance"], Decimal("350000.00")
        )

        # Add 35 more bank lines; query count must remain constant (no N+1!)
        for idx in range(35):
            self._bank_line(
                day=date(2026, 2, 10),
                ref=f"BULK-{idx}",
                desc=f"Bulk {idx}",
                amount="10000",
            )
        with CaptureQueriesContext(connection) as large_ctx:
            resp_large = self.client.get(reverse("dashboard") + "?period=2026-02")
        self.assertEqual(resp_large.status_code, 200)
        self.assertEqual(resp_large.context["dashboard"]["unmatched_count"], 41)
        self.assertEqual(len(small_ctx), len(large_ctx))

    def test_fin02_owner_can_void_stuck_draft_journal_append_only_and_unblock_close(self):
        draft = Journal.objects.create(
            organization=self.org,
            date=date(2026, 1, 20),
            source_key="stuck-draft-1",
            description="Draft yang nyangkut",
            status="draft",
        )
        summary_before = services.monthly_summary(organization=self.org, year=2026, month=1)
        self.assertIn("Ada jurnal draf yang belum diposting.", summary_before["blockers"])

        # Non-owner denied
        with self.assertRaises(PermissionDenied):
            services.void_draft_journal(
                organization=self.org,
                journal=draft,
                reason="Coba batal",
                actor=self.finance,
            )

        # Direct delete still forbidden (append-only)
        with self.assertRaises(ValidationError):
            draft.delete()

        # Owner voids draft cleanly
        voided = services.void_draft_journal(
            organization=self.org,
            journal=draft,
            reason="Draf gagal proses sebelumnya, tidak jadi diposting",
            actor=self.owner,
        )
        self.assertEqual(voided.status, "voided")
        self.assertIsNotNone(voided.voided_at)
        self.assertTrue(
            AuditEvent.objects.filter(
                organization=self.org, action="finance.journal.draft_voided"
            ).exists()
        )
        self.assertTrue(
            DomainEvent.objects.filter(
                organization=self.org, topic="finance.journal.draft_voided"
            ).exists()
        )
        # Idempotent replay with identical reason succeeds; different reason fails
        same = services.void_draft_journal(
            organization=self.org,
            journal=draft,
            reason="Draf gagal proses sebelumnya, tidak jadi diposting",
            actor=self.owner,
        )
        self.assertEqual(same.pk, voided.pk)
        with self.assertRaises(ValidationError):
            services.void_draft_journal(
                organization=self.org,
                journal=draft,
                reason="Alasan berbeda",
                actor=self.owner,
            )

        # Close blocker for draft journal is now cleared
        summary_after = services.monthly_summary(organization=self.org, year=2026, month=1)
        self.assertNotIn("Ada jurnal draf yang belum diposting.", summary_after["blockers"])

        # Posted journal cannot be voided via void_draft_journal
        posted = services.post_journal(
            organization=self.org,
            date=date(2026, 1, 21),
            source_key="posted-1",
            description="Posted entry",
            entries=[("BANK", Decimal("1000"), Decimal("0")), ("EQUITY", Decimal("0"), Decimal("1000"))],
            actor=self.owner,
        )
        with self.assertRaises(ValidationError):
            services.void_draft_journal(
                organization=self.org,
                journal=posted,
                reason="Tidak boleh void posted",
                actor=self.owner,
            )

    def test_fin03_create_invoice_uses_unified_document_counter(self):
        inv1 = services.create_invoice(
            organization=self.org,
            party=self.customer,
            product=self.product,
            quantity=1,
            date=date(2026, 1, 10),
            actor=self.finance,
        )
        inv2 = services.create_invoice(
            organization=self.org,
            party=self.customer,
            product=self.product,
            quantity=1,
            date=date(2026, 1, 11),
            actor=self.finance,
        )
        self.assertEqual(inv1.number, "INV-2026-00001")
        self.assertEqual(inv2.number, "INV-2026-00002")

    def test_bank_interest_and_interest_tax_preserve_revenue_and_balance_sheet(self):
        interest_line = self._bank_line(
            day=date(2026, 1, 31),
            ref="BNI-INT-01",
            desc="BUNGA GIRO JANUARI",
            amount="58834.00",
        )
        tax_line = self._bank_line(
            day=date(2026, 1, 31),
            ref="BNI-TAX-01",
            desc="PAJAK BUNGA GIRO",
            amount="-11766.80",
        )
        # Wrong direction rejected
        with self.assertRaises(ValidationError):
            services.reconcile_bank_adjustment(
                organization=self.org,
                transaction=tax_line,
                kind="bank_interest",
                amount="11766.80",
                reference="bad-dir-1",
                evidence="Test wrong dir",
                actor=self.finance,
            )

        p_int = services.reconcile_bank_adjustment(
            organization=self.org,
            transaction=interest_line,
            kind="bank_interest",
            amount="58834.00",
            reference="int-jan-2026",
            evidence="Bunga giro rekening koran BNI Jan 2026",
            actor=self.finance,
        )
        p_tax = services.reconcile_bank_adjustment(
            organization=self.org,
            transaction=tax_line,
            kind="bank_interest_tax",
            amount="11766.80",
            reference="tax-int-jan-2026",
            evidence="PPh Final 20% atas bunga giro BNI Jan 2026",
            actor=self.finance,
        )
        self.assertEqual(p_int.kind, "bank_interest")
        self.assertEqual(p_tax.kind, "bank_interest_tax")

        # Operating REVENUE must stay 0 (bank interest is PPh Final, not business turnover!)
        summary = services.monthly_summary(organization=self.org, year=2026, month=1)
        self.assertEqual(summary["revenue"], Decimal("0.00"))
        self.assertEqual(summary["profit"], Decimal("0.00"))

        pl = reporting.build_income_statement(
            organization=self.org, start=date(2026, 1, 1), end=date(2026, 1, 31)
        )
        self.assertEqual(pl["operating_revenue"], Decimal("0.00"))
        self.assertEqual(pl["other_income"], Decimal("58834.00"))
        self.assertEqual(pl["bank_interest_tax"], Decimal("11766.80"))
        self.assertEqual(pl["non_operating_net"], Decimal("47067.20"))
        self.assertEqual(pl["net_profit"], Decimal("47067.20"))

        bs = reporting.build_balance_sheet(organization=self.org, as_of=date(2026, 1, 31))
        self.assertTrue(bs["is_balanced"])
        self.assertEqual(bs["total_assets"], Decimal("47067.20"))
        self.assertEqual(bs["total_equity"], Decimal("47067.20"))
        self.assertEqual(bs["difference"], Decimal("0.00"))

    def test_fin06_uniform_domain_events_emitted_across_finance_mutations(self):
        # 1. Bank opening
        services.record_bank_opening(
            organization=self.org,
            account=self.account,
            date=date(2026, 1, 1),
            amount="44219797.00",
            reference="open-jan-2026",
            evidence="Saldo awal BNI 1 Jan 2026",
            actor=self.owner,
        )
        # 2. Bank fee
        fee_line = self._bank_line(
            day=date(2026, 1, 5), ref="FEE-1", desc="Biaya admin", amount="-25000"
        )
        services.reconcile_bank_adjustment(
            organization=self.org,
            transaction=fee_line,
            kind="bank_fee",
            amount="25000",
            reference="fee-1",
            evidence="Biaya admin bank",
            actor=self.finance,
        )
        # 3. Customer advance + apply + invoice cancel + refund
        adv_line = self._bank_line(
            day=date(2026, 1, 6), ref="ADV-1", desc="DP Mitra Alpha", amount="250000"
        )
        adv = services.record_customer_advance(
            organization=self.org,
            party=self.customer,
            transaction=adv_line,
            amount="250000",
            reference="adv-1",
            evidence="DP tes",
            actor=self.finance,
        )
        inv = services.create_invoice(
            organization=self.org,
            party=self.customer,
            product=self.product,
            quantity=1,
            date=date(2026, 1, 7),
            actor=self.finance,
        )
        services.issue_invoice(organization=self.org, invoice=inv, actor=self.finance)
        services.apply_customer_advance(
            organization=self.org,
            advance=adv,
            invoice=inv,
            date=date(2026, 1, 7),
            amount="250000",
            reference="apply-1",
            evidence="Terapkan DP",
            actor=self.finance,
        )
        services.cancel_invoice(
            organization=self.org,
            invoice=inv,
            date=date(2026, 1, 8),
            reason="Peserta batal sebelum tes",
            actor=self.owner,
        )
        refund_line = self._bank_line(
            day=date(2026, 1, 9), ref="REF-1", desc="Refund Mitra Alpha", amount="-250000"
        )
        services.refund_cancelled_invoice(
            organization=self.org,
            invoice=inv,
            transaction=refund_line,
            amount="250000",
            reference="refund-1",
            evidence="Bukti transfer refund",
            actor=self.finance,
        )
        topics = set(
            DomainEvent.objects.filter(organization=self.org).values_list("topic", flat=True)
        )
        for expected in (
            "finance.bank.opening_recorded",
            "finance.bank.posted",
            "finance.customer_advance.recorded",
            "finance.customer_advance.applied",
            "finance.invoice.cancelled",
            "finance.customer_refund.recorded",
        ):
            self.assertIn(expected, topics)
