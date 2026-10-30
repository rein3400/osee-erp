"""Tampilan web pemeriksaan internal chat: pilih, pratinjau, kirim, antre."""

from typing import Any

from django.core.exceptions import ValidationError
from django.http import HttpRequest, HttpResponse, HttpResponseBadRequest
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_GET, require_http_methods

from core.access import organization_required

from .chat_review_forms import (
    ChatReviewGuidanceForm,
    ChatReviewSelectForm,
    ChatReviewSubmitForm,
)
from .chat_reviews import (
    REVIEW_TOKEN_MAX_AGE_SECONDS,
    ReviewConflict,
    conversation_questions,
    eligible_recipients,
    get_own_assistant_message,
    preview_review_packet,
    record_guidance,
    require_review_role,
    stored_source_cards,
    submit_review_request,
    unsign_review_token,
    visible_review_or_404,
    visible_reviews,
)
from .models import ChatMessage

GUIDANCE_LEGAL_NOTE = (
    "Panduan internal — bukan persetujuan pajak formal, bukan pembayaran, "
    "bukan pelaporan (filing), dan bukan pesan eksternal otomatis."
)


def _no_store(response: HttpResponse) -> HttpResponse:
    """Tandai respons snapshot agar tidak disimpan perantara maupun peramban."""
    response["Cache-Control"] = "no-store"
    return response


def _select_form(request: HttpRequest, message: ChatMessage, data: Any = None) -> ChatReviewSelectForm:
    """Bangun formulir pilihan dari baris segar milik peminta."""
    questions = conversation_questions(message.conversation)
    cards = stored_source_cards(message)
    recipients = eligible_recipients(
        request.organization, exclude_user_id=request.user.pk
    )
    form = ChatReviewSelectForm(
        data, questions=questions, cards=cards, recipients=recipients
    )
    form.fields["assistant_message"].initial = message.pk
    return form


def _request_context(request: HttpRequest, message: ChatMessage, form: ChatReviewSelectForm) -> dict:
    """Konteks halaman pilihan dengan penafian panduan vs persetujuan."""
    recipients = eligible_recipients(
        request.organization, exclude_user_id=request.user.pk
    )
    return {
        "message": message,
        "form": form,
        "questions": conversation_questions(message.conversation),
        "has_recipients": bool(recipients),
        "legal_note": GUIDANCE_LEGAL_NOTE,
        "active_nav": "tax",
    }


@organization_required
@require_http_methods(["GET", "POST"])
def chat_review_request(request: HttpRequest) -> HttpResponse:
    """Tampilkan pilihan eksplisit (GET) lalu pratinjau bertanda (POST).

    Pratinjau tidak menyimpan baris tinjauan maupun audit apa pun.
    """
    require_review_role(request.organization, request.user)
    if request.method == "GET":
        raw = request.GET.get("message_id")
        if raw is None or not str(raw).strip():
            return HttpResponseBadRequest(
                "Pilih jawaban pada percakapan untuk dimintakan pemeriksaan."
            )
        message = get_own_assistant_message(
            request.organization, request.user, raw
        )
        return _no_store(
            render(
                request,
                "app/chat_review_request.html",
                _request_context(request, message, _select_form(request, message)),
            )
        )
    try:
        assistant_id = int(str(request.POST.get("assistant_message", "")).strip())
    except (TypeError, ValueError):
        return HttpResponseBadRequest("Pilihan pemeriksaan tidak valid.")
    message = get_own_assistant_message(
        request.organization, request.user, assistant_id
    )
    form = _select_form(request, message, request.POST)
    if not form.is_valid():
        return _no_store(
            render(
                request,
                "app/chat_review_request.html",
                _request_context(request, message, form),
            )
        )
    try:
        packet, token = preview_review_packet(
            organization=request.organization,
            requester=request.user,
            message_id=message.pk,
            question_id=form.cleaned_data["question_message"],
            source_ids=form.cleaned_data["source_ids"],
            recipient_id=form.cleaned_data["recipient"],
            note=form.cleaned_data["note"],
        )
    except ValidationError as exc:
        form.add_error(None, exc)
        return _no_store(
            render(
                request,
                "app/chat_review_request.html",
                _request_context(request, message, form),
            )
        )
    return _no_store(
        render(
            request,
            "app/chat_review_preview.html",
            {
                "packet": packet,
                "review_token": token,
                "recipient": form._recipients[
                    str(form.cleaned_data["recipient"])
                ],
                "note": form.cleaned_data["note"],
                "submit_form": ChatReviewSubmitForm(
                    initial={"token": token}
                ),
                "max_age_minutes": REVIEW_TOKEN_MAX_AGE_SECONDS // 60,
                "legal_note": GUIDANCE_LEGAL_NOTE,
                "active_nav": "tax",
            },
        )
    )


def _render_preview_from_token(
    request: HttpRequest, token: str, submit_form: ChatReviewSubmitForm
) -> HttpResponse | None:
    """Bangun ulang tampilan pratinjau dari token sah untuk koreksi kirim."""
    try:
        payload = unsign_review_token(token)
        packet, _ = preview_review_packet(
            organization=request.organization,
            requester=request.user,
            message_id=payload.get("message"),
            question_id=payload.get("question"),
            source_ids=payload.get("sources"),
            recipient_id=payload.get("recipient"),
            note=payload.get("note", ""),
        )
    except (ValidationError, KeyError, TypeError, ValueError):
        return None
    from django.contrib.auth import get_user_model

    recipient = (
        get_user_model().objects.filter(pk=payload.get("recipient")).first()
    )
    return _no_store(
        render(
            request,
            "app/chat_review_preview.html",
            {
                "packet": packet,
                "review_token": token,
                "recipient": recipient,
                "note": payload.get("note", ""),
                "submit_form": submit_form,
                "max_age_minutes": REVIEW_TOKEN_MAX_AGE_SECONDS // 60,
                "legal_note": GUIDANCE_LEGAL_NOTE,
                "active_nav": "tax",
            },
        )
    )


@organization_required
@require_http_methods(["POST"])
def chat_review_submit(request: HttpRequest) -> HttpResponse:
    """Kirim paket pratinjau; kirim ulang sah kembali ke rekaman yang sama."""
    require_review_role(request.organization, request.user)
    submit_form = ChatReviewSubmitForm(request.POST)
    token = request.POST.get("token", "")
    if not submit_form.is_valid():
        if token:
            rebuilt = _render_preview_from_token(request, str(token), submit_form)
            if rebuilt is not None:
                return rebuilt
        return HttpResponseBadRequest("Konfirmasi pengiriman yang eksplisit wajib.")
    try:
        row, _ = submit_review_request(
            organization=request.organization,
            requester=request.user,
            token=submit_form.cleaned_data["token"],
            confirm=submit_form.cleaned_data["confirm"],
        )
    except ValidationError as exc:
        return HttpResponseBadRequest("; ".join(exc.messages))
    except ReviewConflict as exc:
        conflict = HttpResponseBadRequest(str(exc))
        conflict.status_code = 409
        return conflict
    return redirect(reverse("taxes:chat_review_detail", args=[row.pk]))


@organization_required
@require_GET
def chat_review_inbox(request: HttpRequest) -> HttpResponse:
    """Antrean milik pemirsa; hanya baris yang kedua pihaknya berizin kini."""
    rows = visible_reviews(request.organization, request.user)
    return _no_store(
        render(
            request,
            "app/chat_review_inbox.html",
            {
                "reviews": rows,
                "legal_note": GUIDANCE_LEGAL_NOTE,
                "active_nav": "tax",
            },
        )
    )


@organization_required
@require_http_methods(["GET", "POST"])
def chat_review_detail(request: HttpRequest, pk: Any) -> HttpResponse:
    """Tampilkan snapshot terpilih; penerima mencatat panduan internal."""
    row = visible_review_or_404(request.organization, request.user, pk)
    is_recipient = request.user.pk == row.recipient_id
    form = ChatReviewGuidanceForm()
    if request.method == "POST":
        form = ChatReviewGuidanceForm(request.POST)
        if not is_recipient:
            from django.core.exceptions import PermissionDenied

            raise PermissionDenied(
                "Hanya penerima bernama yang mencatat panduan."
            )
        if form.is_valid():
            try:
                record_guidance(
                    organization=request.organization,
                    actor=request.user,
                    review=row,
                    state=form.cleaned_data["guidance_state"],
                    note=form.cleaned_data["guidance_note"],
                )
            except ValidationError as exc:
                form.add_error(None, exc)
            else:
                return redirect(
                    reverse("taxes:chat_review_detail", args=[row.pk])
                )
    events = list(row.events.select_related("actor").all())
    return _no_store(
        render(
            request,
            "app/chat_review_detail.html",
            {
                "review": row,
                "events": events,
                "is_recipient": is_recipient,
                "guidance_form": form,
                "legal_note": GUIDANCE_LEGAL_NOTE,
                "active_nav": "tax",
            },
        )
    )
