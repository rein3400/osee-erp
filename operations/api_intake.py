"""Signed, idempotent API endpoint and Owner key management for web registration intake.

Boundary (docs/FINANCE-ERP-ARCHITECTURE.md):
- External web registration apps (e.g. osgli / ibt.osee.co.id) push participant/order
  facts into staged Operations intake (`IntakeBatch` + `IntakeRow`).
- Never posts financial journals, never creates invoices, and never marks bank
  transactions or payments as settled.
"""

from datetime import datetime
from decimal import Decimal, InvalidOperation
import hashlib
import hmac
import json
import re
import secrets
import time

from cryptography.fernet import InvalidToken
from django import forms
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods, require_POST

from core.access import organization_required, require_role
from core.audit import record as record_audit
from core.mfa import _cipher
from core.models import DomainEvent, Membership
from core.throttle import allow_attempt
from finance import services as finance

from .models import (
    IntakeBatch,
    IntakeDeliveryReceipt,
    IntakeIntegrationKey,
    IntakeRow,
)
from .services import _event, _save, _text

MAX_API_BODY_BYTES = 512 * 1024
MAX_API_ITEMS = 500
MAX_CLOCK_SKEW_SECONDS = 300
SIGNATURE_PREFIX = "sha256="
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SOURCE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,98}$")

API_HEADERS = [
    "external_id",
    "name",
    "email",
    "phone",
    "planned_date",
    "product_code",
    "product_name",
    "amount_idr",
    "payment_method",
    "payment_reference",
    "payment_status",
    "promo_code",
    "paid_at",
]
API_MAPPING = {
    "external_id": "0",
    "name": "1",
    "email": "2",
    "phone": "3",
    "planned_date": "4",
}


def _json_error(status: int, code: str, detail: str) -> JsonResponse:
    resp = JsonResponse({"error": code, "detail": detail}, status=status)
    resp["Cache-Control"] = "private, no-store"
    return resp


def _encrypt_secret(raw_secret: str) -> str:
    return _cipher().encrypt(raw_secret.encode("utf-8")).decode("ascii")


def decrypt_integration_secret(key: IntakeIntegrationKey) -> str:
    try:
        return _cipher().decrypt(key.secret_encrypted.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise ValidationError(
            "Kunci integrasi tidak dapat didekripsi. Periksa konfigurasi OTP_ENCRYPTION_KEY."
        ) from exc


def compute_signature(
    *, secret: str, timestamp: int, idempotency_key: str, raw_body: bytes
) -> str:
    """Canonical HMAC-SHA256 signature matching osgli OseeErpClient::signRequest."""
    prefix = f"{int(timestamp)}.{idempotency_key}.".encode("utf-8")
    digest = hmac.new(
        secret.encode("utf-8"), prefix + raw_body, hashlib.sha256
    ).hexdigest()
    return f"{SIGNATURE_PREFIX}{digest}"


def _require_owner(organization, actor):
    if (
        actor is None
        or not getattr(actor, "is_authenticated", False)
        or not Membership.objects.filter(
            organization=organization,
            user=actor,
            user__is_active=True,
            role="owner",
        ).exists()
    ):
        raise PermissionDenied("Hanya Owner yang dapat mengelola kunci integrasi.")


@transaction.atomic
def create_integration_key(*, organization, actor, name: str, source: str):
    """Create an org-scoped intake API key; returns (key_obj, raw_secret_once)."""
    org = finance._lock_org(organization)
    _require_owner(org, actor)
    clean_name = _text(name, "Nama integrasi", 120)
    clean_source = _text(source, "Kode sumber", 100).lower()
    if not _SOURCE_SLUG_RE.match(clean_source):
        raise ValidationError(
            "Kode sumber hanya boleh berisi huruf kecil, angka, titik, garis bawah, atau tanda hubung (min 2 karakter)."
        )
    if IntakeIntegrationKey.objects.filter(organization=org, name=clean_name).exists():
        raise ValidationError("Nama kunci integrasi sudah digunakan pada organisasi ini.")

    key_id = f"osee_int_{secrets.token_hex(8)}"
    raw_secret = secrets.token_urlsafe(36)
    key_obj = IntakeIntegrationKey(
        organization=org,
        name=clean_name,
        source=clean_source,
        key_id=key_id,
        secret_encrypted=_encrypt_secret(raw_secret),
        is_active=True,
        created_by=actor,
    )
    key_obj.full_clean()
    key_obj.save()
    record_audit(
        org,
        actor,
        "operations.intake_key.created",
        obj=key_obj,
        detail={"key_id": key_id, "source": clean_source, "name": clean_name},
    )
    return key_obj, raw_secret


@transaction.atomic
def revoke_integration_key(*, organization, actor, key):
    org = finance._lock_org(organization)
    _require_owner(org, actor)
    key_obj = finance._scoped(IntakeIntegrationKey, key, org, lock=True)
    if not key_obj.is_active:
        return key_obj
    key_obj.is_active = False
    key_obj.revoked_at = timezone.now()
    key_obj.revoked_by = actor
    key_obj.full_clean()
    key_obj.save()
    record_audit(
        org,
        actor,
        "operations.intake_key.revoked",
        obj=key_obj,
        detail={"key_id": key_obj.key_id, "source": key_obj.source},
    )
    return key_obj


def _clean_str(value, max_len: int, *, required: bool = False, field: str = "") -> str:
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value.strip()
    else:
        raise ValidationError(f"Field '{field}' harus berupa teks.")
    if len(text) > max_len or any(ord(c) < 32 for c in text):
        raise ValidationError(f"Field '{field}' tidak valid atau terlalu panjang.")
    if required and not text:
        raise ValidationError(f"Field '{field}' wajib diisi.")
    return text


def _normalize_amount_idr(value) -> str:
    if value in (None, ""):
        return ""
    raw = str(value).strip()
    if len(raw) > 30:
        raise ValidationError("Nilai amount_idr tidak valid.")
    try:
        dec = Decimal(raw)
    except InvalidOperation as exc:
        raise ValidationError("Nilai amount_idr harus berupa angka desimal valid.") from exc
    if not dec.is_finite() or dec < Decimal("0"):
        raise ValidationError("Nilai amount_idr tidak boleh negatif atau non-finite.")
    return f"{dec.quantize(Decimal('0.01'))}"


def _parse_planned_date(raw_date: str):
    if not raw_date:
        return "", None
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%Y-%m-%dT%H:%M:%S"):
        try:
            return str(datetime.strptime(raw_date, fmt).date()), None
        except ValueError:
            continue
    return raw_date, "Tanggal tes belum jelas; periksa pada sumber sebelum menerima."


def _stage_api_delivery(
    *,
    key: IntakeIntegrationKey,
    idempotency_key: str,
    payload_sha256: str,
    batch_reference: str,
    items: list[dict],
):
    with transaction.atomic():
        org = finance._lock_org(key.organization)
        locked_key = IntakeIntegrationKey.objects.select_for_update().get(pk=key.pk)
        if not locked_key.is_active:
            return None, "revoked"

        existing = (
            IntakeDeliveryReceipt.objects.filter(
                organization=org,
                source=locked_key.source,
                idempotency_key=idempotency_key,
            )
            .select_related("batch")
            .first()
        )
        if existing:
            if existing.payload_sha256 != payload_sha256:
                return existing, "conflict"
            locked_key.last_used_at = timezone.now()
            locked_key.save(update_fields=["last_used_at"])
            return existing, "replay"

        batch_digest = hashlib.sha256(
            f"{idempotency_key}:{payload_sha256}".encode("utf-8")
        ).hexdigest()
        filename = f"api:{batch_reference[:180]}.json"
        batch = _save(
            IntakeBatch(
                organization=org,
                created_by=locked_key.created_by,
                source=locked_key.source,
                filename=filename,
                digest=batch_digest,
                headers=list(API_HEADERS),
                mapping=dict(API_MAPPING),
            )
        )

        seen_external_ids = set()
        for row_num, item in enumerate(items, 1):
            ext_id = _clean_str(
                item.get("external_id"), 160, required=True, field="external_id"
            )
            name = _clean_str(item.get("name"), 200, required=True, field="name")
            email = _clean_str(item.get("email"), 254, field="email")
            phone = _clean_str(item.get("phone"), 40, field="phone")
            raw_planned = _clean_str(item.get("planned_date"), 40, field="planned_date")
            planned_date, date_issue = _parse_planned_date(raw_planned)

            product_code = _clean_str(item.get("product_code"), 60, field="product_code")
            product_name = _clean_str(item.get("product_name"), 200, field="product_name")
            amount_idr = _normalize_amount_idr(item.get("amount_idr"))
            payment_method = _clean_str(
                item.get("payment_method"), 80, field="payment_method"
            )
            payment_reference = _clean_str(
                item.get("payment_reference"), 120, field="payment_reference"
            )
            payment_status = _clean_str(
                item.get("payment_status"), 40, field="payment_status"
            )
            promo_code = _clean_str(item.get("promo_code"), 60, field="promo_code")
            paid_at = _clean_str(item.get("paid_at"), 60, field="paid_at")

            issues = []
            if ext_id in seen_external_ids:
                issues.append("ID sumber berulang dalam pengiriman; periksa duplikat")
            seen_external_ids.add(ext_id)
            if date_issue:
                issues.append(date_issue)

            raw_row = [
                ext_id,
                name,
                email,
                phone,
                planned_date,
                product_code,
                product_name,
                amount_idr,
                payment_method,
                payment_reference,
                payment_status,
                promo_code,
                paid_at,
            ]
            meta = {
                k: v
                for k, v in {
                    "product_code": product_code,
                    "product_name": product_name,
                    "amount_idr": amount_idr,
                    "payment_method": payment_method,
                    "payment_reference": payment_reference,
                    "payment_status": payment_status,
                    "promo_code": promo_code,
                    "paid_at": paid_at,
                }.items()
                if v
            }
            normalized = {
                "external_id": ext_id,
                "name": name,
                "email": email,
                "phone": phone,
                "planned_date": planned_date,
            }
            if meta:
                normalized["meta"] = meta

            _save(
                IntakeRow(
                    organization=org,
                    created_by=locked_key.created_by,
                    batch=batch,
                    row_number=row_num,
                    raw=raw_row,
                    normalized=normalized,
                    issues=issues,
                    status="pending",
                )
            )

        receipt = IntakeDeliveryReceipt(
            organization=org,
            source=locked_key.source,
            idempotency_key=idempotency_key,
            payload_sha256=payload_sha256,
            key=locked_key,
            batch=batch,
        )
        receipt.full_clean()
        receipt.save()

        locked_key.last_used_at = timezone.now()
        locked_key.save(update_fields=["last_used_at"])

        _event(
            org,
            locked_key.created_by,
            batch,
            "intake.api_received",
            f"Pendaftaran diterima via API ({locked_key.source})",
            after={
                "rows": len(items),
                "key_id": locked_key.key_id,
                "idempotency_key": idempotency_key,
                "sha256": payload_sha256,
            },
        )
        DomainEvent.objects.get_or_create(
            organization=org,
            idempotency_key=f"operations.intake.received:{batch.pk}",
            defaults={
                "topic": "operations.intake.received",
                "aggregate_type": "IntakeBatch",
                "aggregate_id": str(batch.pk),
                "payload": {
                    "batch_id": batch.pk,
                    "source": locked_key.source,
                    "rows": len(items),
                    "idempotency_key": idempotency_key,
                },
            },
        )
        return receipt, "created"


@csrf_exempt
@require_POST
def api_intake_registrations(request):
    """Receive HMAC-signed registration payloads and stage into Operations IntakeBatch."""
    remote_addr = str(request.META.get("REMOTE_ADDR") or "unknown")
    ip_limit = int(getattr(settings, "OSEE_INTAKE_API_IP_RATE_LIMIT", 300))
    key_limit = int(getattr(settings, "OSEE_INTAKE_API_KEY_RATE_LIMIT", 120))
    rate_window = int(getattr(settings, "OSEE_INTAKE_API_RATE_WINDOW", 60))

    if not allow_attempt(f"intake-api-ip:{remote_addr}", limit=ip_limit, seconds=rate_window):
        return _json_error(429, "rate_limited", "Terlalu banyak permintaan dari IP ini.")

    key_id = (request.headers.get("X-OSEE-Key-Id") or "").strip()
    ts_raw = (request.headers.get("X-OSEE-Timestamp") or "").strip()
    idem_key = (request.headers.get("X-OSEE-Idempotency-Key") or "").strip()
    sig_header = (request.headers.get("X-OSEE-Signature") or "").strip()

    if not key_id or not ts_raw or not idem_key or not sig_header:
        return _json_error(
            401,
            "missing_auth_headers",
            "Header X-OSEE-Key-Id, X-OSEE-Timestamp, X-OSEE-Idempotency-Key, dan X-OSEE-Signature wajib diisi.",
        )
    if len(idem_key) > 160 or any(ord(c) < 32 for c in idem_key):
        return _json_error(
            400, "invalid_idempotency_key", "Format X-OSEE-Idempotency-Key tidak valid."
        )

    if not allow_attempt(f"intake-api-key:{key_id}", limit=key_limit, seconds=rate_window):
        return _json_error(429, "rate_limited", "Batas kecepatan kunci integrasi terlampaui.")

    try:
        timestamp = int(ts_raw)
    except ValueError:
        return _json_error(
            401, "invalid_timestamp", "X-OSEE-Timestamp harus berupa Unix epoch detik."
        )

    if abs(int(time.time()) - timestamp) > MAX_CLOCK_SKEW_SECONDS:
        return _json_error(
            401,
            "timestamp_out_of_window",
            "Timestamp kedaluwarsa atau terlalu jauh dari waktu server (±300 detik).",
        )

    if not sig_header.startswith(SIGNATURE_PREFIX):
        return _json_error(
            401, "invalid_signature_format", "Format X-OSEE-Signature harus sha256=<hex>."
        )
    sig_hex = sig_header[len(SIGNATURE_PREFIX) :].lower()
    if not _HEX64_RE.match(sig_hex):
        return _json_error(
            401, "invalid_signature_format", "Format X-OSEE-Signature tidak valid."
        )

    raw_body = request.body
    if not raw_body or len(raw_body) > MAX_API_BODY_BYTES:
        return _json_error(
            413, "payload_size_invalid", "Ukuran payload harus antara 1 byte dan 512 KB."
        )

    key_obj = (
        IntakeIntegrationKey.objects.select_related("organization", "created_by")
        .filter(key_id=key_id)
        .first()
    )
    if not key_obj:
        return _json_error(
            401, "invalid_credentials", "Kunci integrasi atau tanda tangan tidak valid."
        )
    if not key_obj.is_active:
        return _json_error(403, "key_revoked", "Kunci integrasi telah dinonaktifkan.")

    try:
        raw_secret = decrypt_integration_secret(key_obj)
    except ValidationError:
        return _json_error(
            500, "key_unreadable", "Kunci integrasi gagal diverifikasi di server."
        )

    expected_sig = compute_signature(
        secret=raw_secret,
        timestamp=timestamp,
        idempotency_key=idem_key,
        raw_body=raw_body,
    )
    if not hmac.compare_digest(expected_sig, f"{SIGNATURE_PREFIX}{sig_hex}"):
        return _json_error(
            401, "invalid_credentials", "Kunci integrasi atau tanda tangan tidak valid."
        )

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _json_error(
            400, "invalid_json", "Body permintaan harus berupa JSON UTF-8 valid."
        )

    if not isinstance(payload, dict):
        return _json_error(400, "invalid_schema", "Root JSON harus berupa objek.")

    declared_source = payload.get("source")
    if declared_source is not None:
        if (
            not isinstance(declared_source, str)
            or declared_source.strip().lower() != key_obj.source
        ):
            return _json_error(
                403,
                "source_mismatch",
                "Field 'source' tidak sesuai dengan sumber yang diizinkan untuk kunci ini.",
            )

    raw_ref = payload.get("batch_reference")
    if raw_ref is None:
        batch_ref = idem_key
    elif isinstance(raw_ref, str) and raw_ref.strip():
        batch_ref = raw_ref.strip()
    else:
        return _json_error(400, "invalid_schema", "Field 'batch_reference' tidak valid.")
    if len(batch_ref) > 160 or any(ord(c) < 32 for c in batch_ref):
        return _json_error(
            400, "invalid_schema", "Field 'batch_reference' terlalu panjang atau tidak valid."
        )

    items = payload.get("items")
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_API_ITEMS:
        return _json_error(
            400,
            "invalid_items",
            f"Field 'items' wajib berupa daftar dengan 1 hingga {MAX_API_ITEMS} peserta.",
        )
    if any(not isinstance(item, dict) for item in items):
        return _json_error(
            400, "invalid_items", "Setiap elemen pada 'items' harus berupa objek JSON."
        )

    payload_sha256 = hashlib.sha256(raw_body).hexdigest()
    try:
        receipt, outcome = _stage_api_delivery(
            key=key_obj,
            idempotency_key=idem_key,
            payload_sha256=payload_sha256,
            batch_reference=batch_ref,
            items=items,
        )
    except ValidationError as exc:
        detail = "; ".join(exc.messages) if hasattr(exc, "messages") else str(exc)
        return _json_error(400, "validation_error", detail)

    if outcome == "revoked":
        return _json_error(403, "key_revoked", "Kunci integrasi telah dinonaktifkan.")
    if outcome == "conflict":
        return _json_error(
            409,
            "idempotency_conflict",
            "Idempotency key sudah digunakan sebelumnya dengan isi payload berbeda.",
        )

    is_replay = outcome == "replay"
    resp = JsonResponse(
        {
            "status": "staged",
            "batch_id": receipt.batch_id,
            "rows": receipt.batch.rows.count(),
            "idempotent_replay": is_replay,
        },
        status=200 if is_replay else 201,
    )
    resp["Cache-Control"] = "private, no-store"
    return resp


class IntakeKeyCreateForm(forms.Form):
    name = forms.CharField(
        label="Nama kunci / aplikasi",
        max_length=120,
        help_text="Contoh: Web iBT osgli Produksi",
    )
    source = forms.CharField(
        label="Kode sumber pendaftaran",
        max_length=100,
        initial="osgli-ibt",
        help_text="Huruf kecil/angka/strip, contoh: osgli-ibt. Harus cocok dengan OSEE_ERP_SOURCE di aplikasi web.",
    )


@organization_required
@require_http_methods(["GET", "POST"])
def intake_keys(request):
    require_role(request, "owner")
    form = IntakeKeyCreateForm(request.POST or None)
    created_bundle = None
    if request.method == "POST" and form.is_valid():
        try:
            key_obj, raw_secret = create_integration_key(
                organization=request.organization,
                actor=request.user,
                name=form.cleaned_data["name"],
                source=form.cleaned_data["source"],
            )
            created_bundle = {
                "key": key_obj,
                "raw_secret": raw_secret,
                "endpoint_url": request.build_absolute_uri(
                    reverse("api_intake_registrations")
                ),
            }
            messages.success(
                request,
                "Kunci integrasi dibuat. Salin secret sekarang — tidak akan ditampilkan lagi.",
            )
            form = IntakeKeyCreateForm()
        except ValidationError as exc:
            form.add_error(None, "; ".join(exc.messages))

    keys = IntakeIntegrationKey.objects.filter(
        organization=request.organization
    ).select_related("created_by", "revoked_by")
    recent_receipts = (
        IntakeDeliveryReceipt.objects.filter(organization=request.organization)
        .select_related("key", "batch")
        .order_by("-created_at", "-pk")[:20]
    )
    response = render(
        request,
        "operations/intake_keys.html",
        {
            "form": form,
            "keys": keys,
            "recent_receipts": recent_receipts,
            "created_bundle": created_bundle,
            "endpoint_url": request.build_absolute_uri(
                reverse("api_intake_registrations")
            ),
            "active_nav": "operations",
        },
    )
    response["Cache-Control"] = "private, no-store"
    return response


@organization_required
@require_POST
def intake_key_revoke(request, pk):
    require_role(request, "owner")
    key_obj = get_object_or_404(
        IntakeIntegrationKey, organization=request.organization, pk=pk
    )
    try:
        revoke_integration_key(
            organization=request.organization, actor=request.user, key=key_obj
        )
        messages.success(
            request, f"Kunci integrasi '{key_obj.name}' telah dinonaktifkan."
        )
    except ValidationError as exc:
        messages.error(request, "; ".join(exc.messages))
    return redirect("operations:intake_keys")
