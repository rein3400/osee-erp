"""Permintaan pemeriksaan internal atas jawaban chat pajak (A55).

Paket ini adalah serah terima panduan internal, BUKAN tinjauan pajak
formal, persetujuan SPT, pembayaran, pelaporan, atau pesan eksternal
otomatis. Peminta memilih pertanyaan pengguna dan bukti historis yang
tersimpan secara eksplisit; pratinjau ditandatangani tanpa menyimpan
tinjauan; pengiriman wajib konfirmasi dan pemeriksaan segar; penerima
bernama hanya mencatat panduan internal.
"""

from typing import Any, Iterable

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models

from .models import ChatMessage, ValidatedModel


class TaxChatReviewAuditError(ValidationError):
    """Riwayat audit tinjauan bersifat tambahan; mutasi massal ditolak."""


class TaxChatReviewRetentionError(ValidationError):
    """Induk tinjauan tidak dihapus selama baris audit masih ada."""


class TaxChatReviewEventQuerySet(models.QuerySet):
    """QuerySet audit: tolak setiap penulisan ulang atau penghapusan massal."""

    def update(self, *args: Any, **kwargs: Any) -> int:
        """Tolak penulisan ulang riwayat; queryset kosong no-op return0."""
        if not self.exists():
            return 0
        raise TaxChatReviewAuditError(
            "Riwayat tinjauan bersifat tambahan; tidak diubah."
        )

    def delete(self) -> tuple[int, dict[str, int]]:
        """Tolak penghapusan massal; seluruh baris riwayat dipertahankan."""
        raise TaxChatReviewAuditError("Riwayat tinjauan tidak dihapus.")

    def bulk_update(
        self, objs: Iterable[models.Model], fields: Iterable[str], **kwargs: Any
    ) -> int:
        """Tolak jalur bulk_update; tidak melewati perlindungan tambahan."""
        raise TaxChatReviewAuditError(
            "Riwayat tinjauan bersifat tambahan; tidak diubah."
        )

    def bulk_create(
        self, objs: Iterable[models.Model], **kwargs: Any
    ) -> list[models.Model]:
        """Tolak penulisan massal agar setiap baris melewati save()."""
        raise TaxChatReviewAuditError(
            "Setiap baris riwayat tinjauan dicatat satu per satu."
        )


class TaxChatReviewEventManager(
    models.Manager.from_queryset(TaxChatReviewEventQuerySet)
):
    """Manajer audit: cerminkan penolakan QuerySet pada jalur manajer."""

    def update(self, *args: Any, **kwargs: Any) -> int:
        """Tolak penulisan ulang riwayat melalui manajer."""
        raise TaxChatReviewAuditError(
            "Riwayat tinjauan bersifat tambahan; tidak diubah."
        )

    def delete(self) -> tuple[int, dict[str, int]]:
        """Tolak penghapusan massal melalui manajer."""
        raise TaxChatReviewAuditError("Riwayat tinjauan tidak dihapus.")

    def bulk_update(
        self, objs: Iterable[models.Model], fields: Iterable[str], **kwargs: Any
    ) -> int:
        """Tolak jalur bulk_update manajer; tidak melewati perlindungan."""
        raise TaxChatReviewAuditError(
            "Riwayat tinjauan bersifat tambahan; tidak diubah."
        )

    def bulk_create(
        self, objs: Iterable[models.Model], **kwargs: Any
    ) -> list[models.Model]:
        """Tolak penulisan massal manajer agar tiap baris melewati save()."""
        raise TaxChatReviewAuditError(
            "Setiap baris riwayat tinjauan dicatat satu per satu."
        )


class TaxChatReviewRequest(ValidatedModel):
    """Satu permintaan pemeriksaan internal atas satu jawaban chat tersimpan."""

    STATUS_PENDING = "pending"
    STATUS_ACKNOWLEDGED = "acknowledged"
    STATUS_RESOLVED = "resolved"
    STATUS_CHOICES = [
        (STATUS_PENDING, "Menunggu panduan"),
        (STATUS_ACKNOWLEDGED, "Dipahami penerima"),
        (STATUS_RESOLVED, "Selesai ditindaklanjuti"),
    ]

    organization = models.ForeignKey(
        "core.Organization",
        on_delete=models.PROTECT,
        related_name="chat_review_requests",
    )
    requester = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="requested_chat_reviews",
    )
    recipient = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="assigned_chat_reviews",
    )
    message = models.ForeignKey(
        ChatMessage,
        on_delete=models.PROTECT,
        related_name="chat_review_requests",
    )
    question_message = models.ForeignKey(
        ChatMessage,
        on_delete=models.PROTECT,
        related_name="+",
    )
    nonce = models.CharField(max_length=32)
    question_snapshot = models.TextField(max_length=2000)
    answer_snapshot = models.TextField(max_length=6000)
    sources_snapshot = models.JSONField(default=list)
    content_sha = models.CharField(max_length=64)
    note = models.TextField(max_length=1000, blank=True, default="")
    status = models.CharField(
        max_length=16, choices=STATUS_CHOICES, default=STATUS_PENDING
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        base_manager_name = "objects"
        ordering = ["-created_at", "-pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "requester", "nonce"],
                name="unique_chat_review_nonce",
            )
        ]
        indexes = [
            models.Index(fields=["organization", "recipient"]),
            models.Index(fields=["organization", "requester"]),
        ]

    def delete(self, *args: Any, **kwargs: Any) -> tuple[int, dict[str, int]]:
        """Tolak hapus induk selama baris audit masih ada; lindungi riwayat."""
        if self.events.exists():
            raise TaxChatReviewRetentionError(
                "Tinjauan tidak dihapus selama riwayat audit masih ada."
            )
        return super().delete(*args, **kwargs)


class TaxChatReviewEvent(models.Model):
    """Riwayat tambahan status/panduan; tidak diubah atau dihapus."""

    ACTION_CREATED = "dibuat"
    ACTION_REPLAYED = "diulang"
    ACTION_GUIDANCE = "panduan"
    ACTION_CHOICES = [
        (ACTION_CREATED, "Permintaan dibuat"),
        (ACTION_REPLAYED, "Kirim ulang sah diterima"),
        (ACTION_GUIDANCE, "Panduan internal dicatat"),
    ]

    review = models.ForeignKey(
        TaxChatReviewRequest, on_delete=models.PROTECT, related_name="events"
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )
    action = models.CharField(max_length=40, choices=ACTION_CHOICES)
    detail = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = TaxChatReviewEventManager()

    class Meta:
        base_manager_name = "objects"
        ordering = ["created_at", "pk"]

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Simpan hanya baris baru; baris riwayat tidak diubah."""
        if self.pk is not None:
            raise ValidationError(
                "Riwayat tinjauan bersifat tambahan; tidak diubah."
            )
        self.full_clean()
        return super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> None:
        """Riwayat tinjauan tidak dihapus."""
        raise ValidationError("Riwayat tinjauan tidak dihapus.")
