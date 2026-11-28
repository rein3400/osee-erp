"""Bounded Excel/CSV parsing and explicit, repeatable BNI statement mapping."""

import csv
import hashlib
import io
import re
import zipfile
from datetime import date, datetime
from decimal import Decimal, InvalidOperation

from django.core.exceptions import ValidationError
from django.utils import timezone

MAX_BYTES = 5 * 1024 * 1024
MAX_ROWS = 5000
MAX_COLUMNS = 50
ALIASES = {
    "date": {
        "date",
        "tanggal",
        "tanggaltransaksi",
        "transactiondate",
        "tgltransaksi",
        "tgl",
    },
    "reference": {
        "reference",
        "referensi",
        "referensitransaksi",
        "noreferensi",
        "nomorreferensi",
        "transactionid",
        "transactionreference",
        "ref",
        "refno",
        "jurnal",
        "nojurnal",
    },
    "description": {
        "description",
        "keterangan",
        "uraian",
        "deskripsi",
        "transactiondescription",
        "details",
    },
    "amount": {"amount", "nominal", "jumlah", "nilai"},
    "debit": {
        "debit",
        "debet",
        "withdrawal",
        "debitamount",
        "mutasidebet",
        "mutasidebit",
    },
    "credit": {"credit", "kredit", "deposit", "creditamount", "mutasikredit"},
    "balance": {"balance", "saldo", "saldoberjalan", "runningbalance"},
    "currency": {"currency", "matauang", "ccy"},
}


def _header(value):
    return re.sub(r"[^a-z0-9]", "", str(value).strip().lower())


def suggest_mapping(headers):
    result = {}
    for field, names in ALIASES.items():
        found = next(
            (str(i) for i, name in enumerate(headers) if _header(name) in names), ""
        )
        result[field] = found
    return result


def _cell(value):
    if value is None:
        return ""
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, (int, float, Decimal)):
        return {"number": str(value)}
    text = str(value)
    if len(text) > 2000:
        raise ValidationError("Satu sel melebihi 2.000 karakter. Periksa file sumber.")
    return text


def _parse_bni_number(token: str) -> Decimal:
    cleaned = token.strip().replace("\u00a0", "").replace(" ", "")
    cleaned = re.sub(r"^(?:Rp\.?|IDR)", "", cleaned, flags=re.IGNORECASE)
    if not cleaned or cleaned == "-":
        return Decimal("0.00")
    if re.fullmatch(r"-?\d{1,3}(?:\.\d{3})+(?:,\d{2})?", cleaned) or re.fullmatch(
        r"-?\d+,\d{2}", cleaned
    ):
        normalized = cleaned.replace(".", "").replace(",", ".")
    elif re.fullmatch(r"-?\d{1,3}(?:,\d{3})+(?:\.\d{2})?", cleaned) or re.fullmatch(
        r"-?\d+\.\d{2}", cleaned
    ):
        normalized = cleaned.replace(",", "")
    elif re.fullmatch(r"-?\d+", cleaned):
        normalized = cleaned
    else:
        raise ValidationError(
            "Nominal pada PDF rekening koran tidak dapat dibaca secara pasti."
        )
    try:
        value = Decimal(normalized).quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError) as exc:
        raise ValidationError(
            "Nominal pada PDF rekening koran tidak valid."
        ) from exc
    if not value.is_finite() or abs(value) > Decimal("9999999999999999.99"):
        raise ValidationError("Nominal pada PDF melebihi batas wajar.")
    return value


def _format_id_money(amount: Decimal) -> str:
    sign = "-" if amount < 0 else ""
    whole, frac = f"{abs(amount):.2f}".split(".")
    grouped = f"{int(whole):,}".replace(",", ".")
    return f"{sign}{grouped},{frac}"


_BNI_DATE_RE = re.compile(
    r"^(?P<date>\d{2}[/-]\d{2}[/-]\d{4}(?:\s+\d{2}:\d{2}:\d{2})?)\s+(?P<rest>.+)$"
)
_BNI_DK_TAIL_RE = re.compile(
    r"^(?P<desc>.+?)\s+(?P<amount>\d[\d.,]*)\s+(?P<dir>[DKC])\s+(?P<balance>-?\d[\d.,]*)$",
    re.IGNORECASE,
)
_BNI_TWO_COL_TAIL_RE = re.compile(
    r"^(?P<desc>.+?)\s+(?P<debit>-|\d[\d.,]*)\s+(?P<credit>-|\d[\d.,]*)\s+(?P<balance>-?\d[\d.,]*)$"
)
_BNI_SUMMARY_PATTERNS = {
    "opening": re.compile(
        r"(?:saldo\s+awal|opening\s+balance|beginning\s+balance)\s*[:=]?\s*(?:Rp\.?|IDR)?\s*(-?\d[\d.,]*)",
        re.IGNORECASE,
    ),
    "ending": re.compile(
        r"(?:saldo\s+akhir|ending\s+balance|closing\s+balance)\s*[:=]?\s*(?:Rp\.?|IDR)?\s*(-?\d[\d.,]*)",
        re.IGNORECASE,
    ),
    "total_debit": re.compile(
        r"(?:total\s+(?:debet|debit|mutasi\s+debet|mutasi\s+debit))\s*[:=]?\s*(?:Rp\.?|IDR)?\s*(\d[\d.,]*)",
        re.IGNORECASE,
    ),
    "total_credit": re.compile(
        r"(?:total\s+(?:kredit|credit|mutasi\s+kredit|mutasi\s+credit))\s*[:=]?\s*(?:Rp\.?|IDR)?\s*(\d[\d.,]*)",
        re.IGNORECASE,
    ),
}
_BNI_HEADER_NOISE_RE = re.compile(
    r"^(?:halaman|page|rekening\s+koran|account\s+statement|pt\s+bank\s+negara|tanggal\s+transaksi|posting\s+date|mata\s+uang|currency|periode|period|nomor\s+rekening|account\s+number|cabang|branch|saldo\s+awal|saldo\s+akhir|total\s+debet|total\s+debit|total\s+kredit|total\s+credit|opening\s+balance|ending\s+balance|closing\s+balance)\b",
    re.IGNORECASE,
)


def _extract_pdf_lines(page) -> list[str]:
    """Extract logical lines ordered top-to-bottom using pypdf coordinate visitor."""
    fragments: list[tuple[float, float, str]] = []

    def _visitor(text, cm, tm, font_dict, font_size):
        if text and text.strip():
            fragments.append((round(float(tm[5]), 1), float(tm[4]), text.strip()))

    try:
        page.extract_text(visitor_text=_visitor)
    except (KeyError, ValueError, TypeError):
        return []
    if fragments:
        # Group fragments within ~3pt vertical tolerance into visual lines.
        fragments.sort(key=lambda item: (-item[0], item[1]))
        grouped: list[tuple[float, list[tuple[float, str]]]] = []
        for y_pos, x_pos, piece in fragments:
            if grouped and abs(grouped[-1][0] - y_pos) <= 3.0:
                grouped[-1][1].append((x_pos, piece))
            else:
                grouped.append((y_pos, [(x_pos, piece)]))
        lines = []
        for _y, row_pieces in grouped:
            row_pieces.sort(key=lambda item: item[0])
            line = " ".join(piece for _x, piece in row_pieces).strip()
            if line:
                lines.append(line)
        if lines:
            return lines
    if "/Contents" not in page:
        return []
    try:
        fallback = page.extract_text(extraction_mode="layout") or ""
    except (KeyError, ValueError, TypeError):
        try:
            fallback = page.extract_text() or ""
        except Exception:
            return []
    return [" ".join(line.split()) for line in fallback.splitlines() if line.strip()]


def read_bni_pdf_statement(content: bytes):
    """Parse text-based BNI e-statement PDF with mandatory Rp0 running-balance check.

    Fails closed on encrypted/active PDFs, scanned image-only PDFs, unrecognized
    layouts, or any running-balance/summary mismatch.
    """
    from pypdf import PdfReader

    from evidence.services import validate_pdf_content

    validate_pdf_content(content, max_pages=200)
    try:
        reader = PdfReader(io.BytesIO(content), strict=True)
    except Exception as exc:
        raise ValidationError(
            "PDF rekening koran tidak dapat dibaca. Gunakan PDF asli dari bank."
        ) from exc

    all_lines: list[str] = []
    for page in reader.pages:
        all_lines.extend(_extract_pdf_lines(page))
    if not all_lines:
        raise ValidationError(
            "PDF tidak berisi teks yang dapat dibaca (kemungkinan hasil scan gambar). "
            "Unduh e-statement PDF asli (teks) atau format Excel/CSV dari internet banking."
        )

    summary_values: dict[str, Decimal] = {}
    for line in all_lines:
        for key, pattern in _BNI_SUMMARY_PATTERNS.items():
            if key not in summary_values:
                match = pattern.search(line)
                if match:
                    try:
                        summary_values[key] = _parse_bni_number(match.group(1))
                    except ValidationError:
                        pass

    parsed_rows: list[dict] = []
    for line in all_lines:
        if _BNI_HEADER_NOISE_RE.match(line):
            continue
        date_match = _BNI_DATE_RE.match(line)
        if date_match:
            raw_date = date_match.group("date").replace("-", "/")
            rest = date_match.group("rest").strip()
            dk_match = _BNI_DK_TAIL_RE.match(rest)
            two_col_match = None if dk_match else _BNI_TWO_COL_TAIL_RE.match(rest)
            if dk_match:
                desc = dk_match.group("desc").strip()
                amt = _parse_bni_number(dk_match.group("amount"))
                direction = dk_match.group("dir").upper()
                bal = _parse_bni_number(dk_match.group("balance"))
                debit = amt if direction == "D" else Decimal("0.00")
                credit = amt if direction in {"K", "C"} else Decimal("0.00")
            elif two_col_match:
                desc = two_col_match.group("desc").strip()
                debit = _parse_bni_number(two_col_match.group("debit"))
                credit = _parse_bni_number(two_col_match.group("credit"))
                bal = _parse_bni_number(two_col_match.group("balance"))
            else:
                raise ValidationError(
                    "Format kolom transaksi pada PDF belum sesuai pola e-statement BNI. "
                    "Gunakan PDF e-statement BNI standar atau ekspor Excel/CSV."
                )
            if debit < 0 or credit < 0 or (debit and credit) or (not debit and not credit):
                raise ValidationError(
                    "Baris PDF memiliki debit/kredit tidak valid. Periksa e-statement asli."
                )
            parsed_rows.append(
                {
                    "date": raw_date,
                    "description": desc,
                    "debit": debit,
                    "credit": credit,
                    "balance": bal,
                }
            )
            if len(parsed_rows) > MAX_ROWS:
                raise ValidationError(
                    "Maksimum 5.000 transaksi per impor. Pecah PDF menurut periode."
                )
        elif parsed_rows:
            # Multi-line description continuation (ignore stray page numbers like "1 / 58")
            if re.fullmatch(r"\d+(?:\s*/\s*\d+)?", line):
                continue
            if len(parsed_rows[-1]["description"]) + len(line) + 1 <= 500:
                parsed_rows[-1]["description"] = (
                    f"{parsed_rows[-1]['description']} {line}".strip()
                )

    if not parsed_rows:
        raise ValidationError(
            "Tidak ditemukan baris transaksi berformat BNI pada PDF. "
            "Pastikan file adalah e-statement PDF teks asli atau gunakan Excel/CSV."
        )

    # Mandatory mathematical running-balance reconciliation (fail-closed, zero tolerance).
    first = parsed_rows[0]
    inferred_opening = first["balance"] - first["credit"] + first["debit"]
    if "opening" in summary_values and summary_values["opening"] != inferred_opening:
        raise ValidationError(
            "Pemeriksaan saldo awal PDF tidak cocok dengan baris transaksi pertama "
            "(selisih bukan Rp0). Impor PDF dibatalkan demi keamanan data."
        )
    running = inferred_opening
    total_debit = Decimal("0.00")
    total_credit = Decimal("0.00")
    for idx, item in enumerate(parsed_rows, 1):
        running = running + item["credit"] - item["debit"]
        if running != item["balance"]:
            raise ValidationError(
                f"Rekonsiliasi saldo berjalan PDF gagal pada transaksi ke-{idx} "
                "(selisih bukan Rp0). Gunakan Excel/CSV atau periksa PDF sumber."
            )
        total_debit += item["debit"]
        total_credit += item["credit"]

    if "total_debit" in summary_values and summary_values["total_debit"] != total_debit:
        raise ValidationError(
            "Total debit pada ringkasan PDF tidak cocok dengan jumlah baris transaksi."
        )
    if (
        "total_credit" in summary_values
        and summary_values["total_credit"] != total_credit
    ):
        raise ValidationError(
            "Total kredit pada ringkasan PDF tidak cocok dengan jumlah baris transaksi."
        )
    if "ending" in summary_values and summary_values["ending"] != running:
        raise ValidationError(
            "Saldo akhir pada ringkasan PDF tidak cocok dengan saldo transaksi terakhir."
        )

    headers = ["Tanggal", "Keterangan", "Debit", "Kredit", "Saldo", "Mata Uang"]
    rows = [
        [
            item["date"],
            item["description"][:500],
            _format_id_money(item["debit"]) if item["debit"] else "",
            _format_id_money(item["credit"]) if item["credit"] else "",
            _format_id_money(item["balance"]),
            "IDR",
        ]
        for item in parsed_rows
    ]
    return headers, rows


def read_statement(content, filename):
    if len(content) > MAX_BYTES or not content:
        raise ValidationError("Pilih file berukuran 1 byte sampai 5 MB.")
    extension = filename.rsplit(".", 1)[-1].lower()
    if extension == "pdf":
        return read_bni_pdf_statement(content)
    raw = []
    if extension == "csv":
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = content.decode("cp1252")
        try:
            dialect = csv.Sniffer().sniff(text[:8000], delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        reader = csv.reader(io.StringIO(text), dialect)
        try:
            for row in reader:
                raw.append(row)
                if len(raw) > MAX_ROWS + 40:
                    raise ValidationError(
                        "Maksimum 5.000 transaksi per impor. Pecah file menurut periode."
                    )
        except csv.Error as exc:
            raise ValidationError(
                "Struktur CSV tidak dapat dibaca atau satu sel terlalu panjang."
            ) from exc
    elif extension == "xlsx":
        from openpyxl import load_workbook

        try:
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                infos = archive.infolist()
                if (
                    len(infos) > 300
                    or sum(item.file_size for item in infos) > 30 * 1024 * 1024
                ):
                    raise ValidationError(
                        "Ukuran isi Excel terlalu besar setelah dibuka."
                    )
            workbook = load_workbook(
                io.BytesIO(content), read_only=True, data_only=False, keep_links=False
            )
            try:
                sheet = workbook.active
                if sheet.max_row > MAX_ROWS + 40 or sheet.max_column > MAX_COLUMNS:
                    raise ValidationError(
                        "Maksimum 5.000 transaksi dan 50 kolom per impor."
                    )
                for row in sheet.iter_rows():
                    if any(cell.data_type == "f" for cell in row):
                        raise ValidationError(
                            "File berisi formula. Gunakan unduhan bank asli atau salinan nilai tanpa formula."
                        )
                    raw.append([cell.value for cell in row])
            finally:
                workbook.close()
        except ValidationError:
            raise
        except Exception as exc:
            raise ValidationError(
                "Excel tidak dapat dibaca. Gunakan file .xlsx asli yang tidak terenkripsi."
            ) from exc
    elif extension == "xls":
        import xlrd

        try:
            workbook = xlrd.open_workbook(file_contents=content, on_demand=True)
            try:
                sheet = workbook.sheet_by_index(0)
                if sheet.nrows > MAX_ROWS + 40 or sheet.ncols > MAX_COLUMNS:
                    raise ValidationError(
                        "Maksimum 5.000 transaksi dan 50 kolom per impor."
                    )
                for row_index in range(sheet.nrows):
                    values = []
                    for cell in sheet.row(row_index):
                        values.append(
                            xlrd.xldate_as_datetime(cell.value, workbook.datemode)
                            if cell.ctype == xlrd.XL_CELL_DATE
                            else cell.value
                        )
                    raw.append(values)
            finally:
                workbook.release_resources()
        except ValidationError:
            raise
        except Exception as exc:
            raise ValidationError(
                "Excel .xls tidak dapat dibaca. Coba unduh ulang sebagai Excel asli atau CSV; file HTML yang dinamai .xls belum didukung."
            ) from exc
    else:
        raise ValidationError("Format yang didukung: .pdf, .csv, .xlsx, atau .xls.")
    if not raw or any(len(row) > MAX_COLUMNS for row in raw):
        raise ValidationError("File kosong atau memiliki lebih dari 50 kolom.")
    header_index = next(
        (
            i
            for i, row in enumerate(raw[:40])
            if any(_header(cell) in ALIASES["date"] for cell in row)
        ),
        0,
    )
    headers = [
        str(value or f"Kolom {i + 1}")[:120]
        for i, value in enumerate(raw[header_index])
    ]
    rows = [[_cell(value) for value in row] for row in raw[header_index + 1 :]]
    if len(rows) > MAX_ROWS:
        raise ValidationError("File maksimal 5.000 baris data di bawah judul kolom.")
    return headers, rows


def parse_money(value, number_format):
    if isinstance(value, dict):
        text = value.get("number", "")
    else:
        text = str(value).strip().replace("\u00a0", "").replace(" ", "")
        text = re.sub(r"^(?:Rp\.?|IDR)", "", text, flags=re.IGNORECASE)
        if text in {"", "-"}:
            return Decimal("0.00")
        if text.startswith("(") and text.endswith(")"):
            text = "-" + text[1:-1]
        if number_format == "id":
            if not re.fullmatch(r"-?(?:\d+|\d{1,3}(?:\.\d{3})+)(?:,\d{1,2})?", text):
                raise ValidationError(
                    "Nominal tidak sesuai format Indonesia. Periksa pemisah ribuan dan desimal."
                )
            text = text.replace(".", "").replace(",", ".")
        elif number_format == "en":
            if not re.fullmatch(r"-?(?:\d+|\d{1,3}(?:,\d{3})+)(?:\.\d{1,2})?", text):
                raise ValidationError(
                    "Nominal tidak sesuai format internasional. Periksa pemisah ribuan dan desimal."
                )
            text = text.replace(",", "")
        else:
            raise ValidationError("Pilih format angka Indonesia atau internasional.")
    try:
        amount = Decimal(text)
        if (
            not amount.is_finite()
            or abs(amount) > Decimal("9999999999999999.99")
            or amount != amount.quantize(Decimal("0.01"))
        ):
            raise ValueError
        return amount.quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError) as exc:
        raise ValidationError(
            "Nominal tidak valid atau memiliki lebih dari dua angka desimal."
        ) from exc


def parse_timestamp(value):
    if not isinstance(value, str):
        raise ValidationError("Tanggal tidak dikenali. Gunakan kolom tanggal bank.")
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        parsed = None
        for format in (
            "%d/%m/%Y",
            "%d-%m-%Y",
            "%Y/%m/%d",
            "%d/%m/%Y %H:%M:%S",
            "%d %b %Y",
        ):
            try:
                parsed = datetime.strptime(text, format)
                break
            except ValueError:
                continue
    if parsed and timezone.is_aware(parsed):
        parsed = timezone.localtime(parsed).replace(tzinfo=None)
    if (
        not parsed
        or not 2000 <= parsed.year <= 2200
        or parsed.date() > timezone.localdate()
    ):
        raise ValidationError(
            "Tanggal harus lengkap dengan tahun dan tidak boleh di masa depan."
        )
    return parsed


def parse_date(value):
    return parse_timestamp(value).date()


def parse_reference(value):
    if isinstance(value, dict):
        try:
            number = Decimal(value.get("number", ""))
            if (
                not number.is_finite()
                or number < 0
                or number != number.to_integral_value()
                or number >= Decimal("1e15")
            ):
                raise ValueError
            return str(int(number))
        except (ValueError, InvalidOperation) as exc:
            raise ValidationError(
                "Referensi angka Excel tidak aman atau bukan bilangan bulat. Gunakan referensi teks asli bank tanpa kehilangan digit."
            ) from exc
    return str(value).strip()


def normalize_statement(rows, mapping):
    if mapping.get("no_transactions") is True:
        if rows:
            raise ValidationError(
                "Pernyataan tanpa transaksi hanya dapat digunakan untuk file tanpa baris data."
            )
        return [], []
    if not rows:
        raise ValidationError(
            "File tidak memiliki transaksi. Nyatakan tanpa transaksi hanya setelah memeriksa e-statement asli."
        )

    def value(row, field):
        index = mapping.get(field, "")
        return row[int(index)] if index != "" and int(index) < len(row) else ""

    transactions, errors, seen = [], [], set()
    start = int(mapping.get("first_row", 1))
    end = int(mapping.get("last_row", len(rows)) or len(rows))
    if not 1 <= start <= end <= len(rows):
        raise ValidationError("Rentang baris harus berada dalam data file.")
    for number in range(start, end + 1):
        row = rows[number - 1]
        if not any(value != "" for value in row):
            continue
        try:
            timestamp = parse_timestamp(value(row, "date"))
            day = timestamp.date()
            currency = str(value(row, "currency")).strip().upper()
            if currency and currency not in {"IDR", "RP", "RUPIAH"}:
                raise ValidationError("Hanya mutasi dalam Rupiah yang didukung.")
            if mapping.get("amount", "") != "":
                amount = parse_money(value(row, "amount"), mapping["number_format"])
            else:
                debit = parse_money(value(row, "debit"), mapping["number_format"])
                credit = parse_money(value(row, "credit"), mapping["number_format"])
                if debit < 0 or credit < 0 or (debit and credit):
                    raise ValidationError(
                        "Satu baris harus debit atau kredit positif, bukan keduanya."
                    )
                amount = credit - debit
            if not amount:
                raise ValidationError(
                    "Nominal nol bukan transaksi. Sesuaikan rentang baris untuk melewati judul/saldo awal/total."
                )
            description = str(value(row, "description")).strip()
            reference = parse_reference(value(row, "reference"))
            if not reference and mapping.get("reference_mode") == "balance_fingerprint":
                if (
                    mapping.get("balance", "") == ""
                    or value(row, "balance") == ""
                    or not description
                ):
                    raise ValidationError(
                        "Referensi otomatis memerlukan keterangan dan saldo berjalan dari bank."
                    )
                balance = parse_money(value(row, "balance"), mapping["number_format"])
                canonical = f"{timestamp.isoformat(timespec='microseconds')}|{description}|{amount}|{balance}"
                reference = (
                    "BNI-STMT-" + hashlib.sha256(canonical.encode()).hexdigest()[:48]
                )
            if not reference or len(reference) > 160 or len(description) > 500:
                raise ValidationError(
                    "Referensi wajib (maks. 160 karakter), keterangan maks. 500 karakter."
                )
            if reference in seen:
                raise ValidationError(
                    "Referensi kembar di file. Gunakan referensi unik dari bank atau periksa transaksi yang tampak sama."
                )
            seen.add(reference)
            running = None
            if mapping.get("balance", "") != "":
                if value(row, "balance") == "":
                    raise ValidationError(
                        "Saldo berjalan kosong pada kolom yang dipilih."
                    )
                running = str(
                    parse_money(value(row, "balance"), mapping["number_format"])
                )
            transactions.append(
                {
                    "date": day.isoformat(),
                    "timestamp": timestamp.isoformat(),
                    "reference": reference,
                    "description": description,
                    "amount": str(amount),
                    "balance": running,
                    "row": number,
                }
            )
        except (ValidationError, ValueError, IndexError, TypeError) as exc:
            errors.append(
                {
                    "row": number,
                    "message": " ".join(exc.messages)
                    if isinstance(exc, ValidationError)
                    else "Pemetaan kolom tidak valid.",
                }
            )
    if not transactions and not errors:
        errors.append(
            {"row": start, "message": "Tidak ada transaksi dalam rentang ini."}
        )
    return transactions, errors


def canonical_csv(rows):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["date", "reference", "description", "amount"])
    for row in rows:
        writer.writerow(
            [row[name] for name in ("date", "reference", "description", "amount")]
        )
    return output.getvalue()
