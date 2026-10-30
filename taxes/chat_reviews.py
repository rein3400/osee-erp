"""Paket pratinjau bertanda tangan dan pengiriman pemeriksaan internal chat.

Pratinjau mengikat perusahaan, peminta, penerima bernama, jawaban dan
pertanyaan tersimpan, bukti terpilih, ringkasan isi, nonce, dan waktu
tanda. Pengiriman memeriksa ulang seluruh ikatan dari baris segar di
dalam transaksi atomik; tidak ada pesan eksternal, mutasi keuangan,
atau klaim kompetensi profesional di sini.
"""

import hashlib
import json
import secrets
from typing import Any

from django.contrib.auth import get_user_model
from django.contrib.auth.base_user import AbstractBaseUser
from django.core import signing
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import models as django_models
from django.db import transaction
from django.http import Http404

from core.audit import record
from core.models import Membership, Organization

from .chat_review_models import TaxChatReviewEvent, TaxChatReviewRequest
from .knowledge import historical_cards
from .models import ChatConversation, ChatMessage

REVIEW_TOKEN_SALT = "tax-chat-review-v1"
REVIEW_TOKEN_MAX_AGE_SECONDS = 1800
MAX_REVIEW_NOTE_CHARS = 1000
MAX_REVIEW_EVIDENCE = 10
MAX_REVIEW_QUESTION_CHARS = 2000
MAX_REVIEW_ANSWER_CHARS = 6000
REVIEW_ROLES = ("owner", "finance", "reviewer")
GUIDANCE_STATES = (
    TaxChatReviewRequest.STATUS_ACKNOWLEDGED,
    TaxChatReviewRequest.STATUS_RESOLVED,
)


class ReviewConflict(Exception):
    """Nonce yang sama dipakai ulang dengan isi paket yang berbeda."""


def current_role(organization: Organization, user: AbstractBaseUser | None) -> str | None:
    """Kembalikan peran aktif kini pada perusahaan, atau None bila dicabut."""
    membership = (
        Membership.objects.filter(
            organization=organization, user=user, user__is_active=True
        )
        .values_list("role", flat=True)
        .first()
    )
    return membership


def require_review_role(organization: Organization, user: AbstractBaseUser) -> str:
    """Wajibkan peran chat aktif kini; tolak peran lain tanpa membocorkan data."""
    role = current_role(organization, user)
    if role not in REVIEW_ROLES:
        raise PermissionDenied(
            "Permintaan pemeriksaan hanya untuk Owner, Finance, atau Peninjau aktif."
        )
    return role


def eligible_recipients(organization: Organization, *, exclude_user_id: int) -> list:
    """Daftar penerima bernama aktif se-perusahaan selain peminta sendiri."""
    User = get_user_model()
    member_ids = Membership.objects.filter(
        organization=organization,
        role__in=REVIEW_ROLES,
        user__is_active=True,
    ).exclude(user_id=exclude_user_id).values_list("user_id", flat=True)
    return list(User.objects.filter(pk__in=member_ids).order_by("username"))


def get_own_assistant_message(organization: Organization, user: AbstractBaseUser, message_id: Any) -> ChatMessage:
    """Ambil jawaban asisten dari percakapan pribadi milik peminta."""
    try:
        pk = int(str(message_id).strip())
    except (TypeError, ValueError):
        raise Http404("Jawaban tidak tersedia untuk akun ini.") from None
    message = (
        ChatMessage.objects.filter(
            pk=pk,
            role="assistant",
            conversation__organization=organization,
            conversation__created_by=user,
        )
        .select_related("conversation")
        .first()
    )
    if message is None:
        raise Http404("Jawaban tidak tersedia untuk akun ini.")
    return message


def conversation_questions(conversation: ChatConversation) -> list:
    """Daftar pertanyaan pengguna dalam satu percakapan pribadi, berurutan."""
    return list(
        ChatMessage.objects.filter(conversation=conversation, role="user").order_by(
            "pk"
        )
    )


def stored_source_cards(message: ChatMessage) -> list:
    """Kartu sumber historis yang benar-benar tersimpan pada jawaban."""
    cards = historical_cards(message)
    return [card for card in cards if isinstance(card, dict) and card.get("id")]


def normalize_card(card: dict) -> dict:
    """Batasi kartu terpilih pada kolom tampilan yang stabil."""
    return {
        "id": str(card.get("id", "")),
        "title": str(card.get("title", "")),
        "url": str(card.get("url", "")),
        "article": str(card.get("article", "")),
        "reviewed_on": str(card.get("reviewed_on", "")),
    }


def build_preview_packet(
    *,
    message: ChatMessage,
    question: ChatMessage,
    cards: list,
) -> dict:
    """Susun paket tampilan berbatas dari baris tersimpan segar."""
    sources = [normalize_card(card) for card in cards]
    return {
        "message_id": message.pk,
        "question_id": question.pk,
        "question": question.content[:MAX_REVIEW_QUESTION_CHARS],
        "answer": message.content[:MAX_REVIEW_ANSWER_CHARS],
        "sources": sources,
    }


def packet_content_sha(packet: dict) -> str:
    """Ringkasan kanonis atas pertanyaan, jawaban, dan kartu terpilih."""
    canonical = json.dumps(
        {
            "message_id": packet["message_id"],
            "question_id": packet["question_id"],
            "question": packet["question"],
            "answer": packet["answer"],
            "sources": packet["sources"],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sign_review_token(payload: dict) -> str:
    """Tandatangani paket pratinjau beserta nonce dan waktu tanda."""
    signer = signing.TimestampSigner(salt=REVIEW_TOKEN_SALT)
    return signer.sign_object(dict(payload))


def unsign_review_token(
    token: str, *, max_age: int | None = None
) -> dict:
    """Buka dan validasi token pratinjau; tolak palsu dan kedaluwarsa."""
    if max_age is None:
        max_age = REVIEW_TOKEN_MAX_AGE_SECONDS
    signer = signing.TimestampSigner(salt=REVIEW_TOKEN_SALT)
    try:
        payload = signer.unsign_object(str(token), max_age=max_age)
    except signing.SignatureExpired as exc:
        raise ValidationError(
            "Pratinjau kedaluwarsa. Ulangi pilihan pemeriksaan dari jawaban."
        ) from exc
    except signing.BadSignature as exc:
        raise ValidationError(
            "Tanda pratinjau tidak valid. Ulangi pilihan pemeriksaan dari jawaban."
        ) from exc
    if not isinstance(payload, dict):
        raise ValidationError("Isi pratinjau tidak valid.")
    return payload


def preview_review_packet(
    *,
    organization: Organization,
    requester: AbstractBaseUser,
    message_id: Any,
    question_id: Any,
    source_ids: list,
    recipient_id: Any,
    note: str = "",
) -> tuple:
    """Periksa pilihan segar lalu hasilkan paket tampil dan token bertanda.

    Tidak menulis baris tinjauan maupun audit apa pun.
    """
    require_review_role(organization, requester)
    message = get_own_assistant_message(organization, requester, message_id)
    conversation = message.conversation
    try:
        question_pk = int(str(question_id).strip())
    except (TypeError, ValueError):
        raise ValidationError("Pilih pertanyaan dari percakapan yang sama.") from None
    question = (
        ChatMessage.objects.filter(
            pk=question_pk, conversation=conversation, role="user"
        ).first()
    )
    if question is None:
        raise ValidationError("Pilih pertanyaan dari percakapan yang sama.")
    cards = stored_source_cards(message)
    available = {str(card.get("id")): card for card in cards}
    wanted = [str(item) for item in (source_ids or [])]
    if (
        not wanted
        or len(wanted) > MAX_REVIEW_EVIDENCE
        or len(set(wanted)) != len(wanted)
        or any(item not in available for item in wanted)
    ):
        raise ValidationError(
            "Pilih minimal satu dan maksimal "
            f"{MAX_REVIEW_EVIDENCE} bukti dari jawaban yang tersimpan."
        )
    try:
        recipient_pk = int(str(recipient_id).strip())
    except (TypeError, ValueError):
        raise ValidationError("Pilih penerima bernama yang aktif.") from None
    if recipient_pk == requester.pk:
        raise ValidationError("Penerima harus selain peminta sendiri.")
    recipient = (
        get_user_model()
        .objects.filter(pk=recipient_pk, is_active=True)
        .first()
    )
    if recipient is None or current_role(organization, recipient) not in REVIEW_ROLES:
        raise ValidationError(
            "Penerima harus peninjau bernama yang masih aktif di perusahaan ini."
        )
    cleaned_note = (note or "").strip()
    if len(cleaned_note) > MAX_REVIEW_NOTE_CHARS:
        raise ValidationError(
            f"Catatan maksimal {MAX_REVIEW_NOTE_CHARS} karakter."
        )
    packet = build_preview_packet(
        message=message,
        question=question,
        cards=[available[item] for item in wanted],
    )
    payload = {
        "org": organization.pk,
        "requester": requester.pk,
        "recipient": recipient.pk,
        "message": message.pk,
        "question": question.pk,
        "sources": wanted,
        "note": cleaned_note,
        "content_sha": packet_content_sha(packet),
        "nonce": secrets.token_hex(16),
    }
    return packet, sign_review_token(payload)


def _fresh_submit_packet(
    *, organization, requester, payload: dict
) -> tuple:
    """Bangun ulang paket dari baris segar dan samakan dengan isi token."""
    if payload.get("org") != organization.pk:
        raise ValidationError("Pratinjau ini milik perusahaan lain.")
    if payload.get("requester") != requester.pk:
        raise PermissionDenied("Pratinjau ini milik akun lain.")
    require_review_role(organization, requester)
    recipient = (
        get_user_model()
        .objects.filter(pk=payload.get("recipient"), is_active=True)
        .first()
    )
    if (
        recipient is None
        or recipient.pk == requester.pk
        or current_role(organization, recipient) not in REVIEW_ROLES
    ):
        raise ValidationError(
            "Penerima tidak lagi aktif. Ulangi pilihan pemeriksaan."
        )
    message = get_own_assistant_message(
        organization, requester, payload.get("message")
    )
    try:
        question_pk = int(str(payload.get("question")).strip())
    except (TypeError, ValueError):
        raise ValidationError("Pratinjau berubah. Ulangi pilihan pemeriksaan.") from None
    question = (
        ChatMessage.objects.filter(
            pk=question_pk, conversation=message.conversation, role="user"
        ).first()
    )
    if question is None:
        raise ValidationError("Pratinjau berubah. Ulangi pilihan pemeriksaan.")
    cards = stored_source_cards(message)
    available = {str(card.get("id")): card for card in cards}
    wanted = [str(item) for item in (payload.get("sources") or [])]
    if (
        not wanted
        or len(wanted) > MAX_REVIEW_EVIDENCE
        or any(item not in available for item in wanted)
    ):
        raise ValidationError("Pratinjau berubah. Ulangi pilihan pemeriksaan.")
    note = payload.get("note", "")
    if not isinstance(note, str) or len(note.strip()) > MAX_REVIEW_NOTE_CHARS:
        raise ValidationError("Pratinjau berubah. Ulangi pilihan pemeriksaan.")
    packet = build_preview_packet(
        message=message,
        question=question,
        cards=[available[item] for item in wanted],
    )
    if packet_content_sha(packet) != payload.get("content_sha"):
        raise ValidationError(
            "Jawaban atau bukti berubah setelah pratinjau. Ulangi pilihan pemeriksaan."
        )
    nonce = payload.get("nonce", "")
    if not isinstance(nonce, str) or len(nonce) != 32:
        raise ValidationError("Isi pratinjau tidak valid.")
    return packet, recipient, question, note.strip(), nonce


def _existing_review_replay(
    *, organization: Organization, requester: AbstractBaseUser, payload: dict
) -> TaxChatReviewRequest | None:
    """Replay the authorized frozen request without repeating creation eligibility."""
    nonce = payload.get("nonce", "")
    if (
        not isinstance(nonce, str)
        or len(nonce) != 32
        or any(character not in "0123456789abcdef" for character in nonce)
    ):
        raise ValidationError("Isi pratinjau tidak valid.")
    row = (
        TaxChatReviewRequest.objects.select_for_update()
        .filter(organization=organization, requester=requester, nonce=nonce)
        .select_related("requester", "recipient", "organization")
        .first()
    )
    if row is None:
        return None
    if not _both_parties_authorized(row):
        raise Http404("Permintaan pemeriksaan tidak ditemukan.")
    expected = {
        "org": row.organization_id,
        "requester": row.requester_id,
        "recipient": row.recipient_id,
        "message": row.message_id,
        "question": row.question_message_id,
        "sources": [card["id"] for card in row.sources_snapshot],
        "note": row.note,
        "content_sha": row.content_sha,
        "nonce": row.nonce,
    }
    stored_packet = {
        "message_id": row.message_id,
        "question_id": row.question_message_id,
        "question": row.question_snapshot,
        "answer": row.answer_snapshot,
        "sources": row.sources_snapshot,
    }
    identity_fields = ("org", "requester", "recipient", "message", "question")
    if (
        any(type(payload.get(field)) is not int for field in identity_fields)
        or payload != expected
        or packet_content_sha(stored_packet) != row.content_sha
    ):
        raise ReviewConflict(
            "Nonce yang sama dipakai dengan isi berbeda. Buat pratinjau baru."
        )
    TaxChatReviewEvent.objects.create(
        review=row, actor=requester, action=TaxChatReviewEvent.ACTION_REPLAYED,
        detail={"message": row.message_id},
    )
    record(organization, requester, "tax.chat_review.diulang", row, {"message": row.message_id})
    return row


@transaction.atomic
def submit_review_request(
    *, organization: Organization, requester: AbstractBaseUser, token: str, confirm: bool
) -> tuple:
    """Buat rekaman tinjauan dari token sah, atau kembalikan rekaman yang sama.

    Kirim ulang yang sah mengembalikan baris berizin kini yang sama tanpa
    duplikat; nonce sama dengan isi berbeda menimbulkan konflik; pencabutan
    peran tidak pernah dijawab dari cache.
    """
    if confirm is not True:
        raise ValidationError("Centang konfirmasi pengiriman yang eksplisit.")
    payload = unsign_review_token(token)
    if payload.get("org") != organization.pk:
        raise ValidationError("Pratinjau ini milik perusahaan lain.")
    if payload.get("requester") != requester.pk:
        raise PermissionDenied("Pratinjau ini milik akun lain.")
    Organization.objects.select_for_update().get(pk=organization.pk)
    require_review_role(organization, requester)
    existing = _existing_review_replay(
        organization=organization, requester=requester, payload=payload
    )
    if existing is not None:
        return existing, False
    source_message = get_own_assistant_message(
        organization, requester, payload.get("message")
    )
    try:
        question_pk = int(str(payload.get("question")).strip())
        message = ChatMessage.objects.select_for_update().get(
            pk=source_message.pk,
            role="assistant",
            conversation__organization=organization,
            conversation__created_by=requester,
        )
        question = ChatMessage.objects.select_for_update().get(
            pk=question_pk,
            conversation=message.conversation,
            role="user",
        )
    except (ChatMessage.DoesNotExist, TypeError, ValueError) as exc:
        raise ValidationError(
            "Pratinjau berubah. Ulangi pilihan pemeriksaan."
        ) from exc
    packet, recipient, question, note, nonce = _fresh_submit_packet(
        organization=organization, requester=requester, payload=payload
    )
    row, created = TaxChatReviewRequest.objects.get_or_create(
        organization=organization,
        requester=requester,
        nonce=nonce,
        defaults={
            "recipient": recipient,
            "message": message,
            "question_message_id": packet["question_id"],
            "question_snapshot": packet["question"],
            "answer_snapshot": packet["answer"],
            "sources_snapshot": packet["sources"],
            "content_sha": packet_content_sha(packet),
            "note": note,
        },
    )
    if created:
        TaxChatReviewEvent.objects.create(
            review=row,
            actor=requester,
            action=TaxChatReviewEvent.ACTION_CREATED,
            detail={"recipient": recipient.pk, "message": message.pk},
        )
        record(
            organization,
            requester,
            "tax.chat_review.dibuat",
            row,
            {"recipient": recipient.pk, "message": message.pk},
        )
        return row, True
    stable = (
        row.recipient_id == recipient.pk
        and row.message_id == message.pk
        and row.question_message_id == question.pk
        and row.question_snapshot == packet["question"]
        and row.answer_snapshot == packet["answer"]
        and row.sources_snapshot == packet["sources"]
        and row.content_sha == packet_content_sha(packet)
        and row.note == note
    )
    if not stable:
        raise ReviewConflict(
            "Nonce yang sama dipakai dengan isi berbeda. Buat pratinjau baru."
        )
    TaxChatReviewEvent.objects.create(
        review=row,
        actor=requester,
        action=TaxChatReviewEvent.ACTION_REPLAYED,
        detail={"message": message.pk},
    )
    record(
        organization,
        requester,
        "tax.chat_review.diulang",
        row,
        {"message": message.pk},
    )
    return row, False


def _both_parties_authorized(review: TaxChatReviewRequest) -> bool:
    """Peminta dan penerima harus sama-sama berizin aktif kini."""
    organization = review.organization
    return (
        current_role(organization, review.requester) in REVIEW_ROLES
        and current_role(organization, review.recipient) in REVIEW_ROLES
    )


def visible_review_or_404(organization: Organization, user: AbstractBaseUser, pk: Any) -> TaxChatReviewRequest:
    """Kembalikan snapshot bila pemirsa adalah peminta/penerima yang berizin kini."""
    require_review_role(organization, user)
    try:
        row_pk = int(str(pk).strip())
    except (TypeError, ValueError):
        raise Http404("Permintaan pemeriksaan tidak ditemukan.") from None
    row = (
        TaxChatReviewRequest.objects.filter(pk=row_pk, organization=organization)
        .select_related("requester", "recipient", "message", "organization")
        .first()
    )
    if row is None or user.pk not in (row.requester_id, row.recipient_id):
        raise Http404("Permintaan pemeriksaan tidak ditemukan.")
    if not _both_parties_authorized(row):
        raise Http404("Permintaan pemeriksaan tidak ditemukan.")
    return row


def visible_reviews(organization: Organization, user: AbstractBaseUser) -> list:
    """Antrean milik pemirsa yang kedua belah pihaknya masih berizin kini."""
    require_review_role(organization, user)
    rows = (
        TaxChatReviewRequest.objects.filter(organization=organization)
        .filter(django_models.Q(requester=user) | django_models.Q(recipient=user))
        .select_related("requester", "recipient", "organization")
        .order_by("-created_at", "-pk")
    )
    return [row for row in rows if _both_parties_authorized(row)]


@transaction.atomic
def record_guidance(
    *,
    organization: Organization,
    actor: AbstractBaseUser,
    review: TaxChatReviewRequest,
    state: str,
    note: str,
) -> TaxChatReviewEvent:
    """Catat panduan internal penerima; bukan persetujuan pajak formal."""
    require_review_role(organization, actor)
    if actor.pk != review.recipient_id:
        raise PermissionDenied("Hanya penerima bernama yang mencatat panduan.")
    fresh = visible_review_or_404(organization, actor, review.pk)
    if state not in GUIDANCE_STATES:
        raise ValidationError("Pilih keadaan panduan yang valid.")
    cleaned_note = (note or "").strip()
    if len(cleaned_note) > MAX_REVIEW_NOTE_CHARS:
        raise ValidationError(
            f"Catatan panduan maksimal {MAX_REVIEW_NOTE_CHARS} karakter."
        )
    event = TaxChatReviewEvent.objects.create(
        review=fresh,
        actor=actor,
        action=TaxChatReviewEvent.ACTION_GUIDANCE,
        detail={"state": state, "note": cleaned_note},
    )
    fresh.status = state
    fresh.save(update_fields=["status", "updated_at"])
    record(
        organization,
        actor,
        "tax.chat_review.panduan",
        fresh,
        {"state": state},
    )
    return event
