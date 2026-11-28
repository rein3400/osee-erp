"""Structured financial reports derived strictly from posted JournalLine records.

Single source of truth shared by HTML report tabs, General Ledger drill-down,
and multi-sheet XLSX export. Never uses float arithmetic or mutable counters.
"""

from __future__ import annotations

import io
from collections import defaultdict
from decimal import Decimal

from django.core.exceptions import ValidationError
from django.db.models import Sum

from .models import ZERO, JournalLine

ASSET_ACCOUNTS = (
    JournalLine.Account.BANK,
    JournalLine.Account.AR,
    JournalLine.Account.PREPAID,
    JournalLine.Account.SUPPLIER_ADVANCE,
    JournalLine.Account.TAX_RECEIVABLE,
    JournalLine.Account.BANK_TRANSFER,
)
LIABILITY_ACCOUNTS = (
    JournalLine.Account.AP,
    JournalLine.Account.DEFERRED_REVENUE,
    JournalLine.Account.CUSTOMER_ADVANCE,
    JournalLine.Account.CUSTOMER_REFUND,
    JournalLine.Account.TAX_PAYABLE,
    JournalLine.Account.OWN_TAX_PAYABLE,
)
EQUITY_ACCOUNTS = (JournalLine.Account.EQUITY,)
INCOME_ACCOUNTS = (
    JournalLine.Account.REVENUE,
    JournalLine.Account.OTHER_INCOME,
)
EXPENSE_ACCOUNTS = (
    JournalLine.Account.EXPENSE,
    JournalLine.Account.BANK_INTEREST_TAX,
    JournalLine.Account.TAX_EXPENSE,
)
CREDIT_NORMAL_ACCOUNTS = set(LIABILITY_ACCOUNTS) | set(EQUITY_ACCOUNTS) | set(INCOME_ACCOUNTS)


def _safe_excel_text(value: object) -> str:
    text = str(value)
    return (
        "'" + text
        if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r"))
        else text
    )


def _period_movements(organization, start, end) -> dict[str, Decimal]:
    rows = JournalLine.objects.filter(
        organization=organization,
        journal__organization=organization,
        journal__status="posted",
        journal__date__range=(start, end),
    )
    movements = {key: ZERO for key in JournalLine.Account.values}
    for row in rows.values("account").annotate(
        debit=Sum("debit"), credit=Sum("credit")
    ):
        movements[row["account"]] = (row["debit"] or ZERO) - (row["credit"] or ZERO)
    return movements


def build_income_statement(*, organization, start, end) -> dict:
    """Return commercial Profit & Loss separating operating vs non-operating/bank tax."""
    movements = _period_movements(organization, start, end)
    operating_revenue = -movements[JournalLine.Account.REVENUE]
    operating_expense = movements[JournalLine.Account.EXPENSE]
    operating_profit = operating_revenue - operating_expense

    other_income = -movements[JournalLine.Account.OTHER_INCOME]
    bank_interest_tax = movements[JournalLine.Account.BANK_INTEREST_TAX]
    income_tax_expense = movements[JournalLine.Account.TAX_EXPENSE]
    non_operating_net = other_income - bank_interest_tax
    profit_before_corporate_tax = operating_profit + non_operating_net
    net_profit = profit_before_corporate_tax - income_tax_expense

    labels = dict(JournalLine.Account.choices)
    rows = [
        {
            "section": "Pendapatan Usaha",
            "code": JournalLine.Account.REVENUE,
            "name": labels[JournalLine.Account.REVENUE],
            "amount": operating_revenue,
        },
        {
            "section": "Beban Operasional",
            "code": JournalLine.Account.EXPENSE,
            "name": labels[JournalLine.Account.EXPENSE],
            "amount": operating_expense,
        },
        {
            "section": "Pendapatan Non-Operasional",
            "code": JournalLine.Account.OTHER_INCOME,
            "name": labels[JournalLine.Account.OTHER_INCOME],
            "amount": other_income,
        },
        {
            "section": "Pajak Final & Pajak Penghasilan",
            "code": JournalLine.Account.BANK_INTEREST_TAX,
            "name": labels[JournalLine.Account.BANK_INTEREST_TAX],
            "amount": bank_interest_tax,
        },
        {
            "section": "Pajak Final & Pajak Penghasilan",
            "code": JournalLine.Account.TAX_EXPENSE,
            "name": labels[JournalLine.Account.TAX_EXPENSE],
            "amount": income_tax_expense,
        },
    ]
    return {
        "operating_revenue": operating_revenue,
        "operating_expense": operating_expense,
        "operating_profit": operating_profit,
        "other_income": other_income,
        "bank_interest_tax": bank_interest_tax,
        "income_tax_expense": income_tax_expense,
        "non_operating_net": non_operating_net,
        "profit_before_corporate_tax": profit_before_corporate_tax,
        "net_profit": net_profit,
        "rows": rows,
    }


def build_balance_sheet(*, organization, as_of) -> dict:
    """Return cumulative Balance Sheet as of date; proves Assets == Liabilities + Equity."""
    from .services import report_balances

    balances = report_balances(organization=organization, as_of=as_of)
    labels = dict(JournalLine.Account.choices)

    assets = [
        {"code": code, "name": labels[code], "amount": balances[code]}
        for code in ASSET_ACCOUNTS
    ]
    liabilities = [
        {"code": code, "name": labels[code], "amount": -balances[code]}
        for code in LIABILITY_ACCOUNTS
    ]
    base_equity = [
        {"code": code, "name": labels[code], "amount": -balances[code]}
        for code in EQUITY_ACCOUNTS
    ]
    retained_earnings = sum(
        (-balances[code] for code in INCOME_ACCOUNTS), ZERO
    ) - sum((balances[code] for code in EXPENSE_ACCOUNTS), ZERO)
    equity = [
        *base_equity,
        {
            "code": "CURRENT_EARNINGS",
            "name": "Laba / (rugi) berjalan akumulasi",
            "amount": retained_earnings,
        },
    ]

    total_assets = sum((row["amount"] for row in assets), ZERO)
    total_liabilities = sum((row["amount"] for row in liabilities), ZERO)
    total_equity = sum((row["amount"] for row in equity), ZERO)
    total_liabilities_and_equity = total_liabilities + total_equity
    difference = total_assets - total_liabilities_and_equity
    return {
        "as_of": as_of,
        "assets": assets,
        "liabilities": liabilities,
        "equity": equity,
        "retained_earnings": retained_earnings,
        "total_assets": total_assets,
        "total_liabilities": total_liabilities,
        "total_equity": total_equity,
        "total_liabilities_and_equity": total_liabilities_and_equity,
        "difference": difference,
        "is_balanced": difference == ZERO,
    }


def build_cash_flow_summary(*, organization, start, end) -> dict:
    """Summarize ledger BANK movements in [start, end] grouped by counterpart accounts."""
    opening_agg = JournalLine.objects.filter(
        organization=organization,
        journal__organization=organization,
        journal__status="posted",
        journal__date__lt=start,
        account=JournalLine.Account.BANK,
    ).aggregate(debit=Sum("debit"), credit=Sum("credit"))
    opening_cash = (opening_agg["debit"] or ZERO) - (opening_agg["credit"] or ZERO)

    bank_lines = list(
        JournalLine.objects.filter(
            organization=organization,
            journal__organization=organization,
            journal__status="posted",
            journal__date__range=(start, end),
            account=JournalLine.Account.BANK,
        )
        .select_related("journal")
        .order_by("journal__date", "journal_id", "pk")
    )
    journal_ids = [line.journal_id for line in bank_lines]
    counterparts_by_journal: dict[int, list[JournalLine]] = defaultdict(list)
    if journal_ids:
        for line in JournalLine.objects.filter(
            organization=organization,
            journal_id__in=journal_ids,
        ).exclude(account=JournalLine.Account.BANK):
            counterparts_by_journal[line.journal_id].append(line)

    category_map = {
        JournalLine.Account.AR: ("Operasional", "Penerimaan piutang pelanggan"),
        JournalLine.Account.CUSTOMER_ADVANCE: (
            "Operasional",
            "Uang muka & refund uang muka pelanggan",
        ),
        JournalLine.Account.CUSTOMER_REFUND: (
            "Operasional",
            "Pengembalian pesanan dibatalkan",
        ),
        JournalLine.Account.AP: ("Operasional", "Pembayaran tagihan pemasok"),
        JournalLine.Account.SUPPLIER_ADVANCE: (
            "Operasional",
            "Uang muka & pengembalian pemasok",
        ),
        JournalLine.Account.EXPENSE: ("Operasional", "Biaya bank & beban langsung"),
        JournalLine.Account.OTHER_INCOME: (
            "Operasional",
            "Penerimaan bunga bank / jasa giro",
        ),
        JournalLine.Account.BANK_INTEREST_TAX: (
            "Pajak",
            "Pajak bunga bank (PPh Final)",
        ),
        JournalLine.Account.TAX_PAYABLE: ("Pajak", "Penyetoran pajak potongan"),
        JournalLine.Account.OWN_TAX_PAYABLE: (
            "Pajak",
            "Pembayaran pajak penghasilan perusahaan",
        ),
        JournalLine.Account.EQUITY: (
            "Pendanaan & Pembukaan",
            "Setoran modal & saldo awal bank",
        ),
        JournalLine.Account.BANK_TRANSFER: (
            "Transfer Internal",
            "Transfer antarrekening perusahaan",
        ),
    }

    buckets: dict[tuple[str, str], dict[str, Decimal]] = defaultdict(
        lambda: {"inflow": ZERO, "outflow": ZERO, "net": ZERO}
    )
    total_inflow = ZERO
    total_outflow = ZERO

    for bank_line in bank_lines:
        net = bank_line.debit - bank_line.credit
        if net > ZERO:
            total_inflow += net
        else:
            total_outflow += -net
        peers = counterparts_by_journal.get(bank_line.journal_id, [])
        if peers:
            primary = max(peers, key=lambda item: max(item.debit, item.credit))
            bucket_key = category_map.get(
                primary.account, ("Lainnya", f"Transaksi ({primary.account})")
            )
        else:
            bucket_key = ("Lainnya", "Pergerakan kas lainnya")
        entry = buckets[bucket_key]
        if net > ZERO:
            entry["inflow"] += net
        else:
            entry["outflow"] += -net
        entry["net"] += net

    rows = [
        {
            "group": group,
            "label": label,
            "inflow": values["inflow"],
            "outflow": values["outflow"],
            "net": values["net"],
        }
        for (group, label), values in sorted(buckets.items())
    ]
    net_change = total_inflow - total_outflow
    closing_cash = opening_cash + net_change
    return {
        "opening_cash": opening_cash,
        "total_inflow": total_inflow,
        "total_outflow": total_outflow,
        "net_change": net_change,
        "closing_cash": closing_cash,
        "rows": rows,
    }


def build_general_ledger(*, organization, start, end, account_code) -> dict:
    """Return running-balance General Ledger lines for a single allowlisted account."""
    labels = dict(JournalLine.Account.choices)
    if account_code not in labels:
        raise ValidationError("Kode akun buku besar tidak dikenal.")

    credit_normal = account_code in CREDIT_NORMAL_ACCOUNTS
    opening_agg = JournalLine.objects.filter(
        organization=organization,
        journal__organization=organization,
        journal__status="posted",
        journal__date__lt=start,
        account=account_code,
    ).aggregate(debit=Sum("debit"), credit=Sum("credit"))
    opening_raw = (opening_agg["debit"] or ZERO) - (opening_agg["credit"] or ZERO)
    opening_balance = -opening_raw if credit_normal else opening_raw

    queryset = (
        JournalLine.objects.filter(
            organization=organization,
            journal__organization=organization,
            journal__status="posted",
            journal__date__range=(start, end),
            account=account_code,
        )
        .select_related("journal")
        .order_by("journal__date", "journal_id", "pk")
    )

    running = opening_balance
    total_debit = ZERO
    total_credit = ZERO
    entries = []
    for line in queryset:
        total_debit += line.debit
        total_credit += line.credit
        delta = (line.credit - line.debit) if credit_normal else (line.debit - line.credit)
        running += delta
        entries.append(
            {
                "date": line.journal.date,
                "source_key": line.journal.source_key,
                "description": line.journal.description,
                "debit": line.debit,
                "credit": line.credit,
                "balance": running,
                "journal_id": line.journal_id,
            }
        )
    return {
        "account_code": account_code,
        "account_name": labels[account_code],
        "normal_side": "Kredit" if credit_normal else "Debit",
        "opening_balance": opening_balance,
        "total_debit": total_debit,
        "total_credit": total_credit,
        "closing_balance": running,
        "entries": entries,
    }


def export_report_xlsx(*, organization, year: int, month: int) -> bytes:
    """Build multi-sheet commercial financial report XLSX strictly from posted ledger."""
    from openpyxl import Workbook
    from openpyxl.styles import Font

    from .services import monthly_summary

    summary = monthly_summary(organization=organization, year=year, month=month)
    start, end = summary["start"], summary["end"]
    income = build_income_statement(organization=organization, start=start, end=end)
    balance = build_balance_sheet(organization=organization, as_of=end)
    cash_flow = build_cash_flow_summary(organization=organization, start=start, end=end)
    labels = dict(JournalLine.Account.choices)
    period_str = f"{year:04d}-{month:02d}"
    status_label = "Ditutup" if summary["closed"] else "Draf komersial"

    wb = Workbook()
    bold = Font(bold=True)
    money_fmt = "#,##0.00"

    def _style_header(ws, row_idx: int):
        for cell in ws[row_idx]:
            cell.font = bold

    def _fit_columns(ws):
        for column in ws.columns:
            width = max(len(str(cell.value or "")) for cell in column) + 4
            ws.column_dimensions[column[0].column_letter].width = min(max(width, 14), 52)

    # 1. Laba Rugi
    ws_pl = wb.active
    ws_pl.title = "Laba_Rugi"
    ws_pl.append(["Laporan Laba Rugi Komersial", period_str, status_label])
    ws_pl[1][0].font = bold
    ws_pl.append(["Bagian", "Kode Akun", "Nama Akun", "Nominal (IDR)"])
    _style_header(ws_pl, 2)
    for row in income["rows"]:
        ws_pl.append([row["section"], row["code"], row["name"], row["amount"]])
        ws_pl.cell(ws_pl.max_row, 4).number_format = money_fmt
    ws_pl.append([])
    for label, amount in (
        ("Laba Usaha Operasional", income["operating_profit"]),
        ("Pendapatan / (Beban) Non-Operasional Bersih", income["non_operating_net"]),
        ("Laba Sebelum Pajak Penghasilan Badan", income["profit_before_corporate_tax"]),
        ("Laba Bersih Komersial", income["net_profit"]),
    ):
        ws_pl.append(["Ringkasan", "", label, amount])
        ws_pl.cell(ws_pl.max_row, 3).font = bold
        ws_pl.cell(ws_pl.max_row, 4).font = bold
        ws_pl.cell(ws_pl.max_row, 4).number_format = money_fmt
    _fit_columns(ws_pl)

    # 2. Neraca
    ws_bs = wb.create_sheet("Neraca")
    ws_bs.append(["Neraca (Posisi Keuangan)", f"Per {end.isoformat()}", status_label])
    ws_bs[1][0].font = bold
    ws_bs.append(["Kelompok", "Kode Akun", "Nama Akun", "Saldo (IDR)"])
    _style_header(ws_bs, 2)
    for group_name, rows_list, total_label, total_val in (
        ("Aset", balance["assets"], "Total Aset", balance["total_assets"]),
        (
            "Kewajiban",
            balance["liabilities"],
            "Total Kewajiban",
            balance["total_liabilities"],
        ),
        ("Ekuitas", balance["equity"], "Total Ekuitas", balance["total_equity"]),
    ):
        for row in rows_list:
            ws_bs.append([group_name, row["code"], row["name"], row["amount"]])
            ws_bs.cell(ws_bs.max_row, 4).number_format = money_fmt
        ws_bs.append([group_name, "", total_label, total_val])
        ws_bs.cell(ws_bs.max_row, 3).font = bold
        ws_bs.cell(ws_bs.max_row, 4).font = bold
        ws_bs.cell(ws_bs.max_row, 4).number_format = money_fmt
    ws_bs.append([])
    ws_bs.append(
        [
            "Kontrol",
            "",
            "Total Kewajiban + Ekuitas",
            balance["total_liabilities_and_equity"],
        ]
    )
    ws_bs.cell(ws_bs.max_row, 4).number_format = money_fmt
    ws_bs.append(["Kontrol", "", "Selisih Neraca (harus 0)", balance["difference"]])
    ws_bs.cell(ws_bs.max_row, 4).number_format = money_fmt
    _fit_columns(ws_bs)

    # 3. Arus Kas
    ws_cf = wb.create_sheet("Arus_Kas")
    ws_cf.append(["Ringkasan Arus Kas Buku Besar", period_str, status_label])
    ws_cf[1][0].font = bold
    ws_cf.append(["Kategori", "Pos Arus Kas", "Masuk (IDR)", "Keluar (IDR)", "Bersih (IDR)"])
    _style_header(ws_cf, 2)
    for row in cash_flow["rows"]:
        ws_cf.append(
            [row["group"], row["label"], row["inflow"], row["outflow"], row["net"]]
        )
        for col_idx in (3, 4, 5):
            ws_cf.cell(ws_cf.max_row, col_idx).number_format = money_fmt
    ws_cf.append([])
    for label, amount in (
        ("Saldo Awal Kas Buku Besar", cash_flow["opening_cash"]),
        ("Total Kas Masuk", cash_flow["total_inflow"]),
        ("Total Kas Keluar", cash_flow["total_outflow"]),
        ("Kenaikan / (Penurunan) Bersih", cash_flow["net_change"]),
        ("Saldo Akhir Kas Buku Besar", cash_flow["closing_cash"]),
    ):
        ws_cf.append(["Ringkasan", label, "", "", amount])
        ws_cf.cell(ws_cf.max_row, 2).font = bold
        ws_cf.cell(ws_cf.max_row, 5).font = bold
        ws_cf.cell(ws_cf.max_row, 5).number_format = money_fmt
    _fit_columns(ws_cf)

    # 4. Neraca Saldo
    ws_tb = wb.create_sheet("Neraca_Saldo")
    ws_tb.append(["Kode Akun", "Nama Akun", "Debit (IDR)", "Kredit (IDR)", "Status", "Periode"])
    _style_header(ws_tb, 1)
    debit_total = ZERO
    credit_total = ZERO
    for code, value in summary["balances"].items():
        d_val = max(value, ZERO)
        c_val = max(-value, ZERO)
        debit_total += d_val
        credit_total += c_val
        ws_tb.append([code, labels[code], d_val, c_val, status_label, period_str])
        ws_tb.cell(ws_tb.max_row, 3).number_format = money_fmt
        ws_tb.cell(ws_tb.max_row, 4).number_format = money_fmt
    ws_tb.append(["", "Total", debit_total, credit_total, "", ""])
    ws_tb.cell(ws_tb.max_row, 2).font = bold
    ws_tb.cell(ws_tb.max_row, 3).font = bold
    ws_tb.cell(ws_tb.max_row, 4).font = bold
    ws_tb.cell(ws_tb.max_row, 3).number_format = money_fmt
    ws_tb.cell(ws_tb.max_row, 4).number_format = money_fmt
    _fit_columns(ws_tb)

    # 5. Jurnal
    ws_jr = wb.create_sheet("Jurnal")
    ws_jr.append(["Tanggal", "Referensi", "Keterangan", "Kode Akun", "Debit (IDR)", "Kredit (IDR)"])
    _style_header(ws_jr, 1)
    for line in (
        JournalLine.objects.filter(
            organization=organization,
            journal__organization=organization,
            journal__status="posted",
            journal__date__range=(start, end),
        )
        .select_related("journal")
        .order_by("journal__date", "journal_id", "pk")
    ):
        ws_jr.append(
            [
                line.journal.date.isoformat(),
                _safe_excel_text(line.journal.source_key),
                _safe_excel_text(line.journal.description),
                line.account,
                line.debit,
                line.credit,
            ]
        )
        ws_jr.cell(ws_jr.max_row, 5).number_format = money_fmt
        ws_jr.cell(ws_jr.max_row, 6).number_format = money_fmt
    _fit_columns(ws_jr)

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()
