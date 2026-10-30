"""Formulir pilihan eksplisit, pengiriman bertanda, dan panduan internal."""

from typing import Any

from django import forms

from .chat_reviews import (
    GUIDANCE_STATES,
    MAX_REVIEW_EVIDENCE,
    MAX_REVIEW_NOTE_CHARS,
    TaxChatReviewRequest,
)


def _choice_label(text: str, limit: int = 120) -> str:
    """Potong label pilihan tanpa mengubah nilai tersimpan."""
    text = (text or "").strip().replace("\n", " ")
    return text[:limit] + ("…" if len(text) > limit else "")


class ChatReviewSelectForm(forms.Form):
    """Pilihan peminta: pertanyaan, bukti tersimpan, penerima, catatan."""

    assistant_message = forms.IntegerField(widget=forms.HiddenInput())
    question_message = forms.ChoiceField(
        label="Pertanyaan yang dimintakan pemeriksaan",
        choices=(),
        widget=forms.RadioSelect(),
    )
    source_ids = forms.MultipleChoiceField(
        label="Bukti yang dikirim ke peninjau",
        choices=(),
        widget=forms.CheckboxSelectMultiple(),
    )
    recipient = forms.ChoiceField(
        label="Peninjau internal bernama",
        choices=(),
    )
    note = forms.CharField(
        label="Catatan untuk peninjau (opsional)",
        required=False,
        max_length=MAX_REVIEW_NOTE_CHARS,
        widget=forms.Textarea(attrs={"rows": 2, "maxlength": str(MAX_REVIEW_NOTE_CHARS)}),
    )

    def __init__(
        self,
        *args: Any,
        questions=None,
        cards=None,
        recipients=None,
        **kwargs: Any,
    ) -> None:
        """Bangun pilihan hanya dari baris segar milik percakapan peminta."""
        super().__init__(*args, **kwargs)
        self._questions = {str(item.pk): item for item in (questions or [])}
        self._cards = {str(card.get("id")): card for card in (cards or [])}
        self._recipients = {str(user.pk): user for user in (recipients or [])}
        self.fields["question_message"].choices = [
            (pk, _choice_label(item.content)) for pk, item in self._questions.items()
        ]
        self.fields["source_ids"].choices = [
            (key, _choice_label(card.get("title", key)))
            for key, card in self._cards.items()
        ]
        self.fields["recipient"].choices = [
            ("", "Pilih peninjau bernama yang aktif"),
            *[(pk, user.get_username()) for pk, user in self._recipients.items()],
        ]

    def clean_question_message(self) -> str:
        """Terima hanya pertanyaan pengguna dari percakapan yang sama."""
        value = str(self.cleaned_data["question_message"])
        if value not in self._questions:
            raise forms.ValidationError(
                "Pilih pertanyaan dari percakapan yang sama."
            )
        return value

    def clean_source_ids(self) -> list:
        """Terima hanya subset bukti historis yang tersimpan pada jawaban."""
        values = [str(item) for item in self.cleaned_data["source_ids"]]
        if (
            not values
            or len(values) > MAX_REVIEW_EVIDENCE
            or len(set(values)) != len(values)
            or any(item not in self._cards for item in values)
        ):
            raise forms.ValidationError(
                "Pilih minimal satu dan maksimal "
                f"{MAX_REVIEW_EVIDENCE} bukti dari jawaban yang tersimpan."
            )
        return values

    def clean_recipient(self) -> str:
        """Terima hanya penerima bernama aktif; tanpa penugasan otomatis."""
        value = str(self.cleaned_data["recipient"])
        if value not in self._recipients:
            raise forms.ValidationError(
                "Pilih peninjau bernama yang aktif. "
                "Bila belum ada, minta penyiapan peran dahulu."
            )
        return value


class ChatReviewSubmitForm(forms.Form):
    """Pengiriman paket pratinjau dengan konfirmasi eksplisit."""

    token = forms.CharField(widget=forms.HiddenInput())
    confirm = forms.BooleanField(
        required=True,
        label="Saya mengonfirmasi pengiriman pilihan pemeriksaan ini ke peninjau bernama.",
        error_messages={
            "required": "Centang konfirmasi pengiriman yang eksplisit."
        },
    )


class ChatReviewGuidanceForm(forms.Form):
    """Catatan panduan internal oleh penerima bernama."""

    guidance_state = forms.ChoiceField(
        label="Keadaan tindak lanjut panduan",
        choices=[
            (TaxChatReviewRequest.STATUS_ACKNOWLEDGED, "Dipahami — dibahas internal"),
            (TaxChatReviewRequest.STATUS_RESOLVED, "Selesai — arahan tercatat"),
        ],
    )
    guidance_note = forms.CharField(
        label="Catatan panduan internal (opsional)",
        required=False,
        max_length=MAX_REVIEW_NOTE_CHARS,
        widget=forms.Textarea(attrs={"rows": 2, "maxlength": str(MAX_REVIEW_NOTE_CHARS)}),
    )

    def clean_guidance_state(self) -> str:
        """Terima hanya keadaan panduan; bukan status persetujuan formal."""
        value = str(self.cleaned_data["guidance_state"])
        if value not in GUIDANCE_STATES:
            raise forms.ValidationError("Pilih keadaan panduan yang valid.")
        return value
