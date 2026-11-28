"""Tests for Phase 2 Finance UX: Bank search/filter/smart-match, BNI PDF import, Bills filter, Reports/Ledger/XLSX, SEC-01."""

import io
from datetime import date
from decimal import Decimal

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse
from openpyxl import load_workbook
from pypdf import PdfWriter
from reportlab.pdfgen import canvas

from core.models import AccountSecurity, Membership, Organization
from finance import services
from finance.models import (
    BankAccount,
    BankTransaction,
    Bill,
    Party,
    PriceVersion,
    Product,
)
from webapp.statement_import import read_statement

User = get_user_model()


def _make_bni_pdf(lines_per_page: list[list[str]]) -> bytes:
    """Create a realistic text-based multi-page BNI e-statement PDF with ReportLab."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(595, 842))
    c.setFont("Helvetica", 9)
    for page_lines in lines_per_page:
        y = 800
        for line in page_lines:
            c.drawString(30, y, line)
            y -= 14
        c.showPage()
    c.save()
    return buf.getvalue()


class FinanceUxAndPdfTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="OSEE UX PT")
        self.other_org = Organization.objects.create(name="Other PT")
        self.owner = User.objects.create_user(
            username="ux-owner", password="StrongOwnerPassword123!"
        )
        self.finance = User.objects.create_user(
            username="ux-finance", password="StrongFinancePassword123!"
        )
        Membership.objects.create(organization=self.org, user=self.owner, role="owner")
        Membership.objects.create(organization=self.org, user=self.finance, role="finance")
        self.customer_a = Party.objects.create(
            organization=self.org, name="Universitas Nusantara", kind="customer"
        )
        self.customer_b = Party.objects.create(
            organization=self.org, name="Sekolah Harapan", kind="customer"
        )
        self.supplier_a = Party.objects.create(
            organization=self.org, name="ETS Provider", kind="supplier"
        )
        self.supplier_b = Party.objects.create(
            organization=self.org, name="Telkom Internet", kind="supplier"
        )
        self.product = Product.objects.create(
            organization=self.org,
            code="ITP-01",
            name="TOEFL ITP",
            kind="itp",
            default_price=Decimal("500000.00"),
        )
        PriceVersion.objects.create(
            organization=self.org,
            product=self.product,
            kind="selling",
            amount=Decimal("500000.00"),
            effective_from=date(2026, 1, 1),
        )
        self.bni = BankAccount.objects.create(
            organization=self.org,
            name="BNI 4671",
            account_number="0001234671",
        )
        self.bca = BankAccount.objects.create(
            organization=self.org,
            name="BCA 9988",
            account_number="0001239988",
        )

    def _login(self, user, org=None):
        self.client.force_login(user)
        s = self.client.session
        s["organization_id"] = (org or self.org).pk
        s.save()

    def test_bank_search_filters_smart_match_and_account_shortcut(self):
        inv_a = services.create_invoice(
            organization=self.org,
            party=self.customer_a,
            product=self.product,
            quantity=1,
            date=date(2026, 1, 10),
            actor=self.finance,
        )
        services.issue_invoice(organization=self.org, invoice=inv_a, actor=self.finance)
        inv_b = services.create_invoice(
            organization=self.org,
            party=self.customer_b,
            product=self.product,
            quantity=2,
            date=date(2026, 1, 11),
            actor=self.finance,
        )
        services.issue_invoice(organization=self.org, invoice=inv_b, actor=self.finance)

        t_in = BankTransaction.objects.create(
            organization=self.org,
            account=self.bni,
            date=date(2026, 1, 12),
            reference="BNI-001",
            description="TRANSFER UNIVERSITAS NUSANTARA",
            amount=Decimal("500000.00"),
        )
        t_out = BankTransaction.objects.create(
            organization=self.org,
            account=self.bca,
            date=date(2026, 2, 3),
            reference="BCA-002",
            description="BIAYA LISTRIK FEBRUARI",
            amount=Decimal("-125000.00"),
        )
        services.reconcile_bank_adjustment(
            organization=self.org,
            transaction=t_out,
            kind="bank_fee",
            amount="125000.00",
            reference="fee-feb",
            evidence="Admin feb",
            actor=self.finance,
        )

        self._login(self.finance)

        # Card UX: clear status badge + direct import shortcut pre-selecting account
        page = self.client.get(reverse("bank"))
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, "Impor manual (PDF/XLSX/CSV)")
        self.assertContains(page, f"{reverse('bank_import')}?account={self.bni.pk}")

        import_page = self.client.get(f"{reverse('bank_import')}?account={self.bni.pk}")
        self.assertEqual(import_page.status_code, 200)
        self.assertEqual(import_page.context["form"].initial.get("account"), self.bni.pk)

        # Smart match: inv_a (exact 500000 + name match) ranked first for t_in
        txs = {t.pk: t for t in page.context["transactions"]}
        self.assertEqual(txs[t_in.pk].ranked_invoices[0]["doc"].pk, inv_a.pk)
        self.assertIn("Cocok nominal", txs[t_in.pk].ranked_invoices[0]["badge"])

        # Filter direction=out
        r_out = self.client.get(reverse("bank") + "?direction=out")
        self.assertEqual([t.pk for t in r_out.context["transactions"]], [t_out.pk])

        # Filter status=matched
        r_matched = self.client.get(reverse("bank") + "?status=matched")
        self.assertEqual([t.pk for t in r_matched.context["transactions"]], [t_out.pk])

        # Filter account + month
        r_acc = self.client.get(reverse("bank") + f"?account={self.bni.pk}&month=2026-01")
        self.assertEqual([t.pk for t in r_acc.context["transactions"]], [t_in.pk])

        # Search by keyword and by Indonesian formatted amount
        r_q1 = self.client.get(reverse("bank") + "?q=NUSANTARA")
        self.assertEqual([t.pk for t in r_q1.context["transactions"]], [t_in.pk])
        r_q2 = self.client.get(reverse("bank") + "?q=500.000")
        self.assertEqual([t.pk for t in r_q2.context["transactions"]], [t_in.pk])

    def test_bni_pdf_statement_import_roundtrip_and_negative_controls(self):
        # Valid 2-page BNI PDF with wrapped description and exact Rp0 running balance
        valid_pdf = _make_bni_pdf(
            [
                [
                    "PT BANK NEGARA INDONESIA (PERSERO) TBK",
                    "REKENING KORAN",
                    "Saldo Awal : 1.000.000,00",
                    "05/01/2026 09:15:00 TRANSFER MASUK MITRA A 500.000,00 K 1.500.000,00",
                    "REF: INV-2026-00001 PEMBAYARAN TES",
                    "10/01/2026 14:20:00 BIAYA ADMIN BULANAN 25.000,00 D 1.475.000,00",
                ],
                [
                    "Halaman 2",
                    "31/01/2026 23:55:00 BUNGA GIRO JANUARI 58.834,00 K 1.533.834,00",
                    "Total Debet : 25.000,00",
                    "Total Kredit : 558.834,00",
                    "Saldo Akhir : 1.533.834,00",
                ],
            ]
        )
        headers, rows = read_statement(valid_pdf, "01_JANUARI_BNI.pdf")
        self.assertEqual(
            headers, ["Tanggal", "Keterangan", "Debit", "Kredit", "Saldo", "Mata Uang"]
        )
        self.assertEqual(len(rows), 3)
        self.assertIn("REF: INV-2026-00001 PEMBAYARAN TES", rows[0][1])
        self.assertEqual(rows[0][3], "500.000,00")
        self.assertEqual(rows[1][2], "25.000,00")
        self.assertEqual(rows[2][4], "1.533.834,00")

        # End-to-end HTTP upload -> preview -> confirm flow
        self._login(self.finance)
        upload_resp = self.client.post(
            reverse("bank_import"),
            {
                "account": self.bni.pk,
                "file": SimpleUploadedFile(
                    "bni-jan.pdf", valid_pdf, content_type="application/pdf"
                ),
            },
        )
        self.assertEqual(upload_resp.status_code, 302)
        preview_url = upload_resp["Location"]
        preview_get = self.client.get(preview_url)
        self.assertEqual(preview_get.status_code, 200)
        self.assertEqual(
            preview_get.context["form"].initial["reference_mode"], "balance_fingerprint"
        )
        # Submit mapping preview -> signed token
        preview_post = self.client.post(
            preview_url,
            {
                "number_format": "id",
                "reference_mode": "balance_fingerprint",
                "first_row": "1",
                "last_row": "3",
                "date": "0",
                "description": "1",
                "debit": "2",
                "credit": "3",
                "balance": "4",
                "currency": "5",
                "reference": "",
                "amount": "",
            },
        )
        self.assertEqual(preview_post.status_code, 200)
        self.assertEqual(preview_post.context["error_count"], 0)
        self.assertEqual(preview_post.context["row_count"], 3)
        token = preview_post.context["token"]
        self.assertTrue(token)

        # Confirm import
        confirm_resp = self.client.post(
            preview_url,
            {"action": "confirm", "preview_token": token, "confirmed": "yes"},
        )
        self.assertEqual(confirm_resp.status_code, 302)
        self.assertEqual(BankTransaction.objects.filter(organization=self.org).count(), 3)

        # Negative control 1: running balance mismatch rejected (fail-closed)
        bad_balance_pdf = _make_bni_pdf(
            [
                [
                    "05/01/2026 09:15:00 TRANSFER A 500.000,00 K 1.500.000,00",
                    "10/01/2026 14:20:00 BIAYA ADMIN 25.000,00 D 1.400.000,00",
                ]
            ]
        )
        with self.assertRaises(ValidationError):
            read_statement(bad_balance_pdf, "bad.pdf")

        # Negative control 2: blank/scanned PDF without text rejected
        blank_buf = io.BytesIO()
        writer = PdfWriter()
        writer.add_blank_page(width=595, height=842)
        writer.write(blank_buf)
        with self.assertRaises(ValidationError):
            read_statement(blank_buf.getvalue(), "scan.pdf")

        # Negative control 3: PDF with JavaScript rejected by shared validator
        js_buf = io.BytesIO()
        js_writer = PdfWriter()
        js_writer.add_blank_page(width=595, height=842)
        js_writer.add_js("app.alert('xss');")
        js_writer.write(js_buf)
        with self.assertRaises(ValidationError):
            read_statement(js_buf.getvalue(), "evil.pdf")

    def test_bills_search_and_filters(self):
        b1 = services.create_bill(
            organization=self.org,
            supplier=self.supplier_a,
            date=date(2026, 1, 10),
            service_date=date(2026, 1, 10),
            amount="300000",
            category="provider",
            supplier_reference="ETS-INV-77",
            actor=self.finance,
        )
        b2 = services.create_bill(
            organization=self.org,
            supplier=self.supplier_b,
            date=date(2026, 1, 12),
            service_date=date(2026, 1, 12),
            amount="150000",
            category="expense",
            supplier_reference="TLK-88",
            actor=self.finance,
        )
        services.approve_bill(organization=self.org, bill=b2, actor=self.finance)

        self._login(self.finance)
        self.assertEqual(
            [b.pk for b in self.client.get(reverse("bills") + "?q=ETS-INV-77").context["bills"]],
            [b1.pk],
        )
        self.assertEqual(
            [b.pk for b in self.client.get(reverse("bills") + "?status=approved").context["bills"]],
            [b2.pk],
        )
        self.assertEqual(
            [b.pk for b in self.client.get(reverse("bills") + "?category=provider").context["bills"]],
            [b1.pk],
        )

    def test_reports_statements_ledger_drilldown_and_xlsx_export(self):
        inv = services.create_invoice(
            organization=self.org,
            party=self.customer_a,
            product=self.product,
            quantity=1,
            date=date(2026, 1, 10),
            actor=self.finance,
        )
        services.issue_invoice(organization=self.org, invoice=inv, actor=self.finance)
        t_pay = BankTransaction.objects.create(
            organization=self.org,
            account=self.bni,
            date=date(2026, 1, 12),
            reference="PAY-1",
            description="Bayar invoice",
            amount=Decimal("500000.00"),
        )
        services.reconcile_receipt(
            organization=self.org,
            invoice=inv,
            transaction=t_pay,
            amount="500000.00",
            actor=self.finance,
        )
        services.record_delivery(
            organization=self.org,
            invoice=inv,
            date=date(2026, 1, 15),
            evidence="Selesai",
            actor=self.finance,
        )

        self._login(self.finance)
        resp = self.client.get(reverse("reports") + "?period=2026-01")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.context["reports"]["balance_sheet"]["is_balanced"])
        self.assertEqual(
            resp.context["reports"]["income_statement"]["operating_revenue"],
            Decimal("500000.00"),
        )
        self.assertEqual(
            resp.context["reports"]["cash_flow"]["closing_cash"],
            Decimal("500000.00"),
        )

        # General Ledger drilldown
        gl_resp = self.client.get(
            reverse("report_ledger", args=["BANK"]) + "?period=2026-01"
        )
        self.assertEqual(gl_resp.status_code, 200)
        self.assertEqual(gl_resp.context["ledger"]["closing_balance"], Decimal("500000.00"))
        self.assertEqual(
            self.client.get(reverse("report_ledger", args=["NO_SUCH_ACCT"])).status_code,
            404,
        )

        # XLSX export readback via openpyxl
        xlsx_resp = self.client.get(
            reverse("report_export") + "?period=2026-01&kind=xlsx"
        )
        self.assertEqual(xlsx_resp.status_code, 200)
        wb = load_workbook(io.BytesIO(xlsx_resp.content), data_only=True)
        self.assertEqual(
            wb.sheetnames, ["Laba_Rugi", "Neraca", "Arus_Kas", "Neraca_Saldo", "Jurnal"]
        )
        # Check Neraca difference row == 0
        bs_rows = list(wb["Neraca"].iter_rows(values_only=True))
        diff_row = next(r for r in bs_rows if r[2] == "Selisih Neraca (harus 0)")
        self.assertEqual(Decimal(str(diff_row[3])), Decimal("0"))

    def test_sec01_new_staff_created_by_owner_must_change_password_on_first_login(self):
        self._login(self.owner)
        resp = self.client.post(
            reverse("member_create"),
            {
                "username": "restu-finance-new",
                "first_name": "Restu",
                "role": "finance",
                "password1": "TempPassword987654!",
                "password2": "TempPassword987654!",
            },
        )
        self.assertRedirects(resp, reverse("settings"), fetch_redirect_response=False)
        created = User.objects.get(username="restu-finance-new")
        sec = AccountSecurity.objects.get(user=created)
        self.assertTrue(sec.require_password_change)

        # First login -> redirected to password_change before reaching dashboard
        self.client.logout()
        login_resp = self.client.post(
            reverse("login"),
            {"username": "restu-finance-new", "password": "TempPassword987654!"},
        )
        self.assertEqual(login_resp.status_code, 302)
        dash_resp = self.client.get(reverse("dashboard"))
        self.assertRedirects(dash_resp, reverse("password_change"))

        # After changing password -> require_password_change cleared & dashboard accessible
        pwd_resp = self.client.post(
            reverse("password_change"),
            {
                "old_password": "TempPassword987654!",
                "new_password1": "PermanentStrongPass2026!",
                "new_password2": "PermanentStrongPass2026!",
            },
        )
        self.assertEqual(pwd_resp.status_code, 302)
        sec.refresh_from_db()
        self.assertFalse(sec.require_password_change)
        self.assertEqual(self.client.get(reverse("dashboard")).status_code, 200)
