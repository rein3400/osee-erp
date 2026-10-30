"""Alur lengkap permintaan pemeriksaan internal chat pajak (A55)."""

import json
import uuid
from datetime import date
from unittest.mock import _patch, patch

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models.deletion import ProtectedError
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from core.models import AuditEvent, Membership, Organization
from taxes import chat_reviews
from taxes.chat_review_models import TaxChatReviewAuditError, TaxChatReviewEvent
from taxes.models import (
    ChatConversation,
    ChatMessage,
    ExternalTaxReview,
    TaxChatReviewRequest,
    TaxObligation,
    TaxProfile,
)
from taxes.services import seed_tax_sources


def _clock() -> _patch:
    """Patch chat localdate to the fixed synthetic review date."""
    return patch("taxes.chat.timezone.localdate", return_value=date(2026, 9, 9))


@override_settings(OPENROUTER_API_KEY="")
class ChatReviewWorkflowTests(TestCase):
    """GET formulir -> POST pratinjau (tanpa mutasi) -> kirim -> baca."""

    @classmethod
    def setUpTestData(cls):
        users = {}
        for username in (
            "review-owner",
            "review-finance",
            "review-reviewer",
            "review-auditor",
            "review-outsider",
        ):
            users[username] = get_user_model().objects.create_user(username=username)
        cls.owner = users["review-owner"]
        cls.finance = users["review-finance"]
        cls.reviewer = users["review-reviewer"]
        cls.auditor = users["review-auditor"]
        cls.outsider = users["review-outsider"]
        cls.org = Organization.objects.create(name="PT Tinjau Internal Sintetis")
        cls.other_org = Organization.objects.create(name="PT Lain Sintetis")
        for user, role in [
            (cls.owner, "owner"),
            (cls.finance, "finance"),
            (cls.reviewer, "reviewer"),
            (cls.auditor, "auditor"),
        ]:
            Membership.objects.create(
                user=user, organization=cls.org, role=role
            )
        Membership.objects.create(
            user=cls.outsider, organization=cls.other_org, role="owner"
        )
        seed_tax_sources(
            reviewed_by="Pengulas pengetahuan sintetis",
            review_reference="Fixture tinjauan sumber sintetis",
        )

    def setUp(self):
        clock = _clock()
        clock.start()
        self.addCleanup(clock.stop)
        self.client.force_login(self.owner)

    def ask(self, message, **extra):
        """Kirim pertanyaan chat nyata dan kembalikan payload JSON."""
        response = self.client.post(
            reverse("taxes:chat_api"),
            data=json.dumps({"message": message, **extra}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        return response.json()

    def make_pair(self, question="Apa bedanya PPh 23 dan PP 23? <b>Uji</b>"):
        """Buat satu pasang tanya-jawab nyata dalam percakapan pribadi baru."""
        payload = self.ask(question)
        conversation = ChatConversation.objects.get(pk=payload["conversation_id"])
        assistant = ChatMessage.objects.get(
            pk=payload["message_id"], role="assistant"
        )
        user_question = conversation.messages.filter(role="user").last()
        from taxes.knowledge import historical_cards

        cards = historical_cards(assistant)
        self.assertGreaterEqual(len(cards), 2)
        return conversation, assistant, user_question, cards

    def preview(self, assistant, user_question, cards, recipient, note=""):
        """Kirim pratinjau dan kembalikan token yang ditandatangani."""
        selection = [cards[0]["id"], cards[1]["id"]]
        response = self.client.post(
            reverse("taxes:chat_review_request"),
            {
                "assistant_message": str(assistant.pk),
                "question_message": str(user_question.pk),
                "source_ids": selection,
                "recipient": str(recipient.pk),
                "note": note,
            },
        )
        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        self.assertIn('name="token"', content)
        token = response.context["review_token"]
        self.assertTrue(token)
        return token, selection, content

    def submit(self, token, confirm="on"):
        """Kirim paket pratinjau dengan konfirmasi eksplisit."""
        return self.client.post(
            reverse("taxes:chat_review_submit"),
            {"token": token, "confirm": confirm},
        )

    def monetary_counts(self):
        """Hitung catatan moneter yang tidak boleh berubah oleh alur tinjauan."""
        return (
            TaxObligation.objects.count(),
            TaxProfile.objects.count(),
            ExternalTaxReview.objects.count(),
        )

    def test_formulir_memilih_pertanyaan_bukti_dan_penerima(self):
        """GET menampilkan pilihan eksplisit; bukan salinan seluruh percakapan."""
        conversation, assistant, user_question, cards = self.make_pair()
        other = self.ask(
            "Apa kewajiban perusahaan non-PKP?",
            conversation_id=str(conversation.pk),
        )
        other_question = ChatMessage.objects.get(
            conversation=conversation, content__contains="non-PKP", role="user"
        )
        self.assertEqual(other["conversation_id"], str(conversation.pk))

        response = self.client.get(
            reverse("taxes:chat_review_request"),
            {"message_id": str(assistant.pk)},
        )
        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        self.assertIn("Minta pemeriksaan", content)
        self.assertIn("panduan internal", content.lower())
        self.assertIn("bukan persetujuan", content.lower())
        self.assertIn(str(user_question.pk), content)
        self.assertIn(str(other_question.pk), content)
        self.assertIn(cards[0]["title"], content)
        self.assertIn(self.finance.username, content)
        self.assertNotIn(self.owner.username + "</option>", content)
        second_answer = ChatMessage.objects.get(
            conversation=conversation,
            role="assistant",
            content__contains="invoice komersial",
        )
        self.assertNotIn(second_answer.content, content)
        self.assertNotIn("UU PPN", content)
        self.assertIn("no-store", response["Cache-Control"])

    def test_pratinjau_tidak_menyimpan_lalu_kirim_membuat_satu_rekaman(self):
        """Pratinjau tanpa mutasi; kirim menyimpan satu snapshot lalu dibaca."""
        conversation, assistant, user_question, cards = self.make_pair()
        before = self.monetary_counts()
        audits_before = AuditEvent.objects.filter(
            action__startswith="tax.chat_review."
        ).count()

        token, selection, preview_content = self.preview(
            assistant, user_question, cards, self.finance, note="Mohon arahan awal."
        )
        from django.utils.html import escape

        self.assertEqual(TaxChatReviewRequest.objects.count(), 0)
        self.assertEqual(
            AuditEvent.objects.filter(action__startswith="tax.chat_review.").count(),
            audits_before,
        )
        self.assertIn(escape(user_question.content[:60]), preview_content)
        self.assertIn(escape(assistant.content[:60]), preview_content)
        self.assertIn(escape(cards[0]["title"]), preview_content)
        self.assertIn(escape(cards[1]["title"]), preview_content)
        self.assertNotIn(escape(cards[2]["title"]), preview_content)
        self.assertIn("no-store", self.client.post(
            reverse("taxes:chat_review_request"),
            {
                "assistant_message": str(assistant.pk),
                "question_message": str(user_question.pk),
                "source_ids": selection,
                "recipient": str(self.finance.pk),
            },
        )["Cache-Control"])

        response = self.submit(token)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(TaxChatReviewRequest.objects.count(), 1)
        row = TaxChatReviewRequest.objects.get()
        self.assertEqual(row.question_snapshot, user_question.content[:2000])
        self.assertEqual(row.answer_snapshot, assistant.content[:6000])
        self.assertEqual(
            [card["id"] for card in row.sources_snapshot], selection
        )
        self.assertEqual(row.status, "pending")
        self.assertEqual(self.monetary_counts(), before)
        self.assertEqual(
            AuditEvent.objects.filter(action="tax.chat_review.dibuat").count(), 1
        )

        detail_url = response["Location"]
        self.client.force_login(self.finance)
        detail = self.client.get(detail_url)
        self.assertEqual(detail.status_code, 200)
        body = detail.content.decode()
        self.assertIn(escape(user_question.content[:60]), body)
        self.assertIn(escape(cards[0]["title"]), body)
        self.assertNotIn(escape(cards[2]["title"]), body)
        self.assertIn("panduan internal", body.lower())
        self.assertIn("bukan persetujuan", body.lower())
        self.assertIn("no-store", detail["Cache-Control"])

        guidance = self.client.post(
            detail_url,
            {"guidance_state": "acknowledged", "guidance_note": "Bahas di rapat."},
        )
        self.assertIn(guidance.status_code, (200, 302))
        row.refresh_from_db()
        self.assertEqual(row.status, "acknowledged")
        self.assertEqual(
            AuditEvent.objects.filter(action="tax.chat_review.panduan").count(), 1
        )
        self.assertEqual(self.monetary_counts(), before)

    def test_bukti_hanya_yang_dipilih_tidak_semua(self):
        """Snapshot hanya memuat kartu terpilih; kartu lain tidak bocor."""
        conversation, assistant, user_question, cards = self.make_pair()
        token, selection, _ = self.preview(
            assistant, user_question, cards, self.reviewer
        )
        self.assertEqual(len(selection), 2)
        response = self.submit(token)
        self.assertEqual(response.status_code, 302)
        from django.utils.html import escape

        row = TaxChatReviewRequest.objects.get()
        self.assertEqual(len(row.sources_snapshot), 2)
        self.client.force_login(self.reviewer)
        body = self.client.get(response["Location"]).content.decode()
        self.assertIn(escape(cards[0]["title"]), body)
        self.assertNotIn(escape(cards[2]["title"]), body)

    def test_mutasi_sumber_setelah_pratinjau_ditolak(self):
        """Snapshot tersimpan berubah setelah pratinjau; kirim harus gagal."""
        conversation, assistant, user_question, cards = self.make_pair()
        token, _, _ = self.preview(
            assistant, user_question, cards, self.finance
        )
        metadata = dict(assistant.metadata)
        stored = [dict(card) for card in metadata["source_cards"]]
        stored[0]["title"] = "Judul yang diubah setelah pratinjau"
        metadata["source_cards"] = stored
        assistant.metadata = metadata
        assistant.save(update_fields=["metadata"])

        response = self.submit(token)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(TaxChatReviewRequest.objects.count(), 0)

    def test_peran_tidak_berhak_dan_dicabut_ditolak(self):
        """Auditor ditolak; pencabutan kini menutup akses formulir dan kirim."""
        conversation, assistant, user_question, cards = self.make_pair()
        self.client.force_login(self.auditor)
        self.assertEqual(
            self.client.get(
                reverse("taxes:chat_review_request"),
                {"message_id": str(assistant.pk)},
            ).status_code,
            403,
        )
        self.client.force_login(self.owner)
        token, _, _ = self.preview(
            assistant, user_question, cards, self.finance
        )
        Membership.all_objects.filter(
            user=self.finance, organization=self.org
        ).update(is_active=False)
        response = self.submit(token)
        self.assertIn(response.status_code, (400, 403))
        self.assertEqual(TaxChatReviewRequest.objects.count(), 0)
        Membership.all_objects.filter(
            user=self.finance, organization=self.org
        ).update(is_active=True)

    def test_lintas_org_percakapan_rusak_palsu_kedaluwarsa(self):
        """ID asing/rusak, token palsu, dan token kedaluwarsa semuanya gagal."""
        conversation, assistant, user_question, cards = self.make_pair()
        other_conversation, _, _, _ = self.make_pair(
            question="Bagaimana menyiapkan pajak bulanan?"
        )
        other_question = other_conversation.messages.filter(role="user").last()

        self.client.force_login(self.outsider)
        self.assertEqual(
            self.client.get(
                reverse("taxes:chat_review_request"),
                {"message_id": str(assistant.pk)},
            ).status_code,
            404,
        )
        self.client.force_login(self.owner)
        for bad in ("bukan-angka", "999999", ""):
            params = {"message_id": bad} if bad else {}
            self.assertEqual(
                self.client.get(
                    reverse("taxes:chat_review_request"), params
                ).status_code,
                404 if bad else 400,
            )

        cross = self.client.post(
            reverse("taxes:chat_review_request"),
            {
                "assistant_message": str(assistant.pk),
                "question_message": str(other_question.pk),
                "source_ids": [cards[0]["id"]],
                "recipient": str(self.finance.pk),
            },
        )
        self.assertEqual(cross.status_code, 200)
        self.assertTrue(cross.context["form"].errors)
        self.assertEqual(TaxChatReviewRequest.objects.count(), 0)

        token, _, _ = self.preview(
            assistant, user_question, cards, self.finance
        )
        forged = token[:-4] + ("abcd" if not token.endswith("abcd") else "efgh")
        self.assertEqual(self.submit(forged).status_code, 400)
        self.client.force_login(self.finance)
        self.assertEqual(self.submit(token).status_code, 403)
        self.client.force_login(self.owner)
        with patch.object(
            chat_reviews, "REVIEW_TOKEN_MAX_AGE_SECONDS", -1
        ):
            self.assertEqual(self.submit(token).status_code, 400)
        self.assertEqual(TaxChatReviewRequest.objects.count(), 0)

    def test_putar_ulang_sah_tidak_ganda_perubahan_ditolak_konflik(self):
        """Kirim ulang sah kembali ke rekaman sama; isi beda kunci sama konflik."""
        conversation, assistant, user_question, cards = self.make_pair()
        token, selection, _ = self.preview(
            assistant, user_question, cards, self.finance
        )
        first = self.submit(token)
        self.assertEqual(first.status_code, 302)
        row = TaxChatReviewRequest.objects.get()
        replay = self.submit(token)
        self.assertEqual(replay.status_code, 302)
        self.assertEqual(replay["Location"], first["Location"])
        self.assertEqual(TaxChatReviewRequest.objects.count(), 1)
        self.assertEqual(TaxChatReviewRequest.objects.get().pk, row.pk)

        payload = chat_reviews.unsign_review_token(token)
        altered_sources = [cards[2]["id"]]
        fresh_message = ChatMessage.objects.get(pk=payload["message"])
        fresh_question = ChatMessage.objects.get(pk=payload["question"])
        available = {
            card["id"]: card
            for card in chat_reviews.stored_source_cards(fresh_message)
        }
        altered_packet = chat_reviews.build_preview_packet(
            message=fresh_message,
            question=fresh_question,
            cards=[available[item] for item in altered_sources],
        )
        altered = dict(
            payload,
            sources=altered_sources,
            content_sha=chat_reviews.packet_content_sha(altered_packet),
        )
        conflict_token = chat_reviews.sign_review_token(altered)
        conflict = self.submit(conflict_token)
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(TaxChatReviewRequest.objects.count(), 1)

        metadata = dict(assistant.metadata)
        stored = [dict(card) for card in metadata["source_cards"]]
        stored[1]["title"] = "Berubah setelah kirim berhasil"
        metadata["source_cards"] = stored
        assistant.metadata = metadata
        assistant.save(update_fields=["metadata"])
        row.refresh_from_db()
        original_snapshot = (
            row.question_snapshot,
            row.answer_snapshot,
            [dict(card) for card in row.sources_snapshot],
            row.content_sha,
            row.status,
        )
        original_location = first["Location"]
        monetary_before_frozen = self.monetary_counts()
        frozen = self.submit(token)
        self.assertEqual(frozen.status_code, 302)
        self.assertEqual(frozen["Location"], original_location)
        self.assertEqual(TaxChatReviewRequest.objects.count(), 1)
        self.assertEqual(TaxChatReviewRequest.objects.get().pk, row.pk)
        row.refresh_from_db()
        self.assertEqual(
            (
                row.question_snapshot,
                row.answer_snapshot,
                [dict(card) for card in row.sources_snapshot],
                row.content_sha,
                row.status,
            ),
            original_snapshot,
        )
        self.assertEqual(self.monetary_counts(), monetary_before_frozen)
        self.assertIn(
            chat_reviews.current_role(self.org, self.owner),
            chat_reviews.REVIEW_ROLES,
        )
        self.assertIn(
            chat_reviews.current_role(self.org, self.finance),
            chat_reviews.REVIEW_ROLES,
        )

    def test_putar_ulang_tetap_beku_setelah_koreksi_sumber(self):
        """M4aP01: putar ulang sah tidak mengulang validasi isi sekali-pakai."""
        _, assistant, question, cards = self.make_pair()
        monetary_before = self.monetary_counts()
        token, _, _ = self.preview(assistant, question, cards, self.finance)
        first = self.submit(token)
        self.assertEqual(first.status_code, 302)
        saved = TaxChatReviewRequest.objects.get()
        original_snapshot = (
            saved.question_snapshot,
            saved.answer_snapshot,
            [dict(card) for card in saved.sources_snapshot],
            saved.content_sha,
            saved.status,
        )
        metadata = dict(assistant.metadata)
        sources = [dict(card) for card in metadata["source_cards"]]
        sources[1]["title"] = "Source corrected after completed submission"
        metadata["source_cards"] = sources
        assistant.metadata = metadata
        assistant.save(update_fields=["metadata"])
        replay = self.submit(token)
        self.assertEqual(replay.status_code, 302)
        self.assertEqual(replay["Location"], first["Location"])
        self.assertEqual(TaxChatReviewRequest.objects.count(), 1)
        saved.refresh_from_db()
        self.assertEqual(
            (
                saved.question_snapshot,
                saved.answer_snapshot,
                [dict(card) for card in saved.sources_snapshot],
                saved.content_sha,
                saved.status,
            ),
            original_snapshot,
        )
        self.assertEqual(self.monetary_counts(), monetary_before)
        self.assertIn(
            chat_reviews.current_role(self.org, self.owner),
            chat_reviews.REVIEW_ROLES,
        )
        self.assertIn(
            chat_reviews.current_role(self.org, self.finance),
            chat_reviews.REVIEW_ROLES,
        )

    def test_kirim_awal_memvalidasi_baris_terkunci_sebelum_pembuatan(self):
        """M4aP02: koreksi tepat sebelum lock akuisisi menolak kirim awal.

        Acuan induk: reviews/M4a-parent-probes/parent_m4_lock_probe.py.
        Saksi interleaving terkendali pada seam select_for_update aktual,
        bukan klaim race PostgreSQL nyata.
        """
        _, assistant, question, cards = self.make_pair()
        monetary_before = self.monetary_counts()
        token, _, _ = self.preview(assistant, question, cards, self.finance)
        manager = ChatMessage.objects
        original = manager.select_for_update
        observations: list = []

        def acquire_after_correction(*args, **kwargs):
            if not observations:
                observations.append(assistant.pk)
                self.assertEqual(
                    manager.filter(pk=assistant.pk).update(
                        content="Real correction immediately before source-lock acquisition"
                    ),
                    1,
                )
            return original(*args, **kwargs)

        with patch.object(
            manager, "select_for_update", side_effect=acquire_after_correction
        ):
            response = self.submit(token)
        self.assertEqual(observations, [assistant.pk])
        self.assertEqual(response.status_code, 400)
        self.assertEqual(TaxChatReviewRequest.objects.count(), 0)
        self.assertEqual(self.monetary_counts(), monetary_before)

    def test_pencabutan_tidak_dapat_memakai_cache_kirim_ulang(self):
        """Kirim ulang sah setelah pencabutan penerima tetap ditolak."""
        conversation, assistant, user_question, cards = self.make_pair()
        token, _, _ = self.preview(
            assistant, user_question, cards, self.finance
        )
        self.assertEqual(self.submit(token).status_code, 302)
        Membership.all_objects.filter(
            user=self.finance, organization=self.org
        ).update(is_active=False)
        try:
            replay = self.submit(token)
            self.assertIn(replay.status_code, (400, 403, 404))
            self.assertEqual(TaxChatReviewRequest.objects.count(), 1)
            self.client.force_login(self.finance)
            self.assertEqual(
                self.client.get(
                    reverse("taxes:chat_review_inbox")
                ).status_code,
                403,
            )
        finally:
            Membership.all_objects.filter(
                user=self.finance, organization=self.org
            ).update(is_active=True)

    def test_penerima_tidak_mendapat_akses_percakapan_penuh(self):
        """Penerima membaca snapshot terpilih; riwayat pribadi pengirim tertutup."""
        conversation, assistant, user_question, cards = self.make_pair()
        second = self.ask(
            "Apa kewajiban perusahaan non-PKP?",
            conversation_id=str(conversation.pk),
        )
        self.assertEqual(second["conversation_id"], str(conversation.pk))
        second_question = ChatMessage.objects.get(
            conversation=conversation, content__contains="non-PKP", role="user"
        )
        token, _, _ = self.preview(
            assistant, user_question, cards, self.finance
        )
        location = self.submit(token)["Location"]

        self.client.force_login(self.finance)
        self.assertEqual(
            self.client.get(
                reverse("taxes:conversation_api", args=[conversation.pk])
            ).status_code,
            404,
        )
        body = self.client.get(location).content.decode()
        self.assertNotIn(second_question.content, body)
        inbox = self.client.get(reverse("taxes:chat_review_inbox"))
        self.assertEqual(inbox.status_code, 200)
        self.assertNotIn(second_question.content, inbox.content.decode())

        self.client.force_login(self.outsider)
        self.assertEqual(
            self.client.get(location).status_code, 404
        )
        self.client.force_login(self.auditor)
        self.assertEqual(self.client.get(location).status_code, 403)
        self.assertEqual(
            self.client.get(reverse("taxes:chat_review_inbox")).status_code, 403
        )

    def test_peminta_dan_auditor_tidak_dapat_mencatat_panduan(self):
        """Panduan hanya oleh penerima bernama; peminta/auditor ditolak."""
        conversation, assistant, user_question, cards = self.make_pair()
        token, _, _ = self.preview(
            assistant, user_question, cards, self.finance
        )
        location = self.submit(token)["Location"]
        payload = {"guidance_state": "resolved", "guidance_note": "Bukan penerima."}
        self.assertEqual(self.client.post(location, payload).status_code, 403)
        self.client.force_login(self.auditor)
        self.assertEqual(self.client.post(location, payload).status_code, 403)
        self.assertEqual(
            self.client.post(
                reverse("taxes:chat_review_submit"),
                {"token": token, "confirm": "on"},
            ).status_code,
            403,
        )
        row = TaxChatReviewRequest.objects.get()
        self.assertEqual(row.status, "pending")
        self.client.force_login(self.owner)
        inbox = self.client.get(reverse("taxes:chat_review_inbox"))
        self.assertEqual(inbox.status_code, 200)
        self.assertContains(inbox, "Menunggu panduan")

    def test_riwayat_audit_bertahan_tanpa_mutasi_keuangan(self):
        """Status/panduan tercatat berurutan; label bukan persetujuan formal."""
        conversation, assistant, user_question, cards = self.make_pair()
        before = self.monetary_counts()
        token, _, _ = self.preview(
            assistant, user_question, cards, self.finance
        )
        location = self.submit(token)["Location"]
        self.client.force_login(self.finance)
        self.client.post(
            location,
            {"guidance_state": "resolved", "guidance_note": "Cukup sebagai arahan."},
        )
        events = AuditEvent.objects.filter(
            action__startswith="tax.chat_review."
        ).order_by("pk")
        actions = [event.action for event in events]
        self.assertEqual(
            actions,
            ["tax.chat_review.dibuat", "tax.chat_review.panduan"],
        )
        body = self.client.get(location).content.decode().lower()
        self.assertIn("panduan internal", body)
        self.assertIn("bukan persetujuan", body)
        self.assertNotIn("kompeten", body)
        self.assertNotIn("menyetujui spt", body)
        self.assertEqual(self.monetary_counts(), before)

    def test_tanpa_peninjau_aktif_tidak_ada_penugasan_otomatis(self):
        """Tanpa penerima aktif: siapkan peran, bukan menugaskan otomatis."""
        solo_user = get_user_model().objects.create_user(username="review-solo")
        solo_org = Organization.objects.create(name="PT Solo Sintetis")
        Membership.objects.create(
            user=solo_user, organization=solo_org, role="owner"
        )
        self.client.force_login(solo_user)
        payload = self.ask("Apa bedanya PPh 23 dan PP 23?")
        assistant = ChatMessage.objects.get(
            pk=payload["message_id"], role="assistant"
        )
        response = self.client.get(
            reverse("taxes:chat_review_request"),
            {"message_id": str(assistant.pk)},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("peninjau aktif", response.content.decode().lower())
        bad = self.client.post(
            reverse("taxes:chat_review_request"),
            {
                "assistant_message": str(assistant.pk),
                "question_message": str(
                    ChatConversation.objects.get(
                        pk=payload["conversation_id"]
                    ).messages.filter(role="user").first().pk
                ),
                "source_ids": ["pp20-2026"],
                "recipient": str(solo_user.pk),
            },
        )
        self.assertEqual(bad.status_code, 200)
        self.assertEqual(TaxChatReviewRequest.objects.count(), 0)

    def test_escaping_musuh_pada_pertanyaan_dan_kartu_sumber(self):
        """HTML musuh pada pertanyaan/kartu tampil sebagai teks, bukan markup."""
        conversation, assistant, user_question, cards = self.make_pair()
        metadata = dict(assistant.metadata)
        stored = [dict(card) for card in metadata["source_cards"]]
        stored[0]["title"] = '<script>alert("sumber")</script>'
        metadata["source_cards"] = stored
        assistant.metadata = metadata
        assistant.save(update_fields=["metadata"])
        from taxes.knowledge import historical_cards

        cards = historical_cards(
            ChatMessage.objects.get(pk=assistant.pk, role="assistant")
        )

        form_page = self.client.get(
            reverse("taxes:chat_review_request"),
            {"message_id": str(assistant.pk)},
        ).content.decode()
        self.assertIn("&lt;script&gt;", form_page)
        self.assertNotIn('<script>alert("sumber")</script>', form_page)
        self.assertIn("&lt;b&gt;Uji&lt;/b&gt;", form_page)
        self.assertNotIn("<b>Uji</b>", form_page)

        _, _, preview_content = self.preview(
            ChatMessage.objects.get(pk=assistant.pk),
            user_question,
            cards,
            self.finance,
        )
        self.assertIn("&lt;script&gt;", preview_content)
        self.assertNotIn('<script>alert("sumber")</script>', preview_content)

    def test_kirim_tanpa_konfirmasi_dan_tanpa_csrf_ditolak(self):
        """Konfirmasi eksplisit wajib; CSRF tetap ditegakkan pada pengiriman."""
        conversation, assistant, user_question, cards = self.make_pair()
        token, _, _ = self.preview(
            assistant, user_question, cards, self.finance
        )
        missing = self.client.post(
            reverse("taxes:chat_review_submit"), {"token": token}
        )
        self.assertEqual(missing.status_code, 200)
        self.assertEqual(TaxChatReviewRequest.objects.count(), 0)

        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.owner)
        denied = csrf_client.post(
            reverse("taxes:chat_review_submit"),
            {"token": token, "confirm": "on"},
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(TaxChatReviewRequest.objects.count(), 0)

    def create_actual_review(self):
        """Buat tinjauan lewat produsen HTTP nyata lalu pastikan ada audit."""
        _, answer, question, cards = self.make_pair()
        token, _, _ = self.preview(answer, question, cards, self.reviewer)
        response = self.submit(token)
        self.assertEqual(response.status_code, 302)
        review = TaxChatReviewRequest.objects.get(message=answer)
        self.assertGreater(
            TaxChatReviewEvent.objects.filter(review=review).count(), 0
        )
        return review

    def test_event_queryset_update_must_preserve_history(self):
        """Pembaruan massal ditolak; baris riwayat tidak ditulis ulang."""
        review = self.create_actual_review()
        before = list(TaxChatReviewEvent.objects.filter(review=review).values())
        with self.assertRaises(ValidationError):
            TaxChatReviewEvent.objects.filter(review=review).update(
                detail={"tampered": True}
            )
        self.assertEqual(
            list(TaxChatReviewEvent.objects.filter(review=review).values()),
            before,
        )

    def test_event_queryset_delete_must_preserve_history(self):
        """Hapus massal ditolak; seluruh baris riwayat tetap ada."""
        review = self.create_actual_review()
        before = list(TaxChatReviewEvent.objects.filter(review=review).values())
        with self.assertRaises(ValidationError):
            TaxChatReviewEvent.objects.filter(review=review).delete()
        self.assertEqual(
            list(TaxChatReviewEvent.objects.filter(review=review).values()),
            before,
        )

    def test_event_bulk_update_must_preserve_history(self):
        """Jalur bulk_update ORM tidak melewati perlindungan tambahan."""
        review = self.create_actual_review()
        events = list(TaxChatReviewEvent.objects.filter(review=review))
        before = list(TaxChatReviewEvent.objects.filter(review=review).values())
        for event in events:
            event.detail = {"tampered": True}
        with self.assertRaises(ValidationError):
            TaxChatReviewEvent.objects.bulk_update(events, ["detail"])
        self.assertEqual(
            list(TaxChatReviewEvent.objects.filter(review=review).values()),
            before,
        )

    def test_request_instance_delete_must_not_cascade_away_events(self):
        """Hapus induk tidak menghilangkan baris audit anak."""
        review = self.create_actual_review()
        pk = review.pk
        before = list(
            TaxChatReviewEvent.objects.filter(review_id=pk).values()
        )
        with self.assertRaises((ValidationError, ProtectedError)):
            review.delete()
        self.assertTrue(TaxChatReviewRequest.objects.filter(pk=pk).exists())
        self.assertEqual(
            list(TaxChatReviewEvent.objects.filter(review_id=pk).values()),
            before,
        )

    def _review_history_readback(self) -> dict[str, list[dict[str, object]]]:
        """Read every persisted review, event and core audit field for comparison."""
        return {
            "requests": list(TaxChatReviewRequest.objects.order_by("pk").values()),
            "events": list(TaxChatReviewEvent.objects.order_by("pk").values()),
            "audit": list(AuditEvent.objects.order_by("pk").values()),
        }

    def _assert_reverse_event_reparent_denied(self, operation: str) -> None:
        """Produce two real HTTP reviews; related writes cannot move old history."""
        source = self.create_actual_review()
        destination = self.create_actual_review()
        self.assertNotEqual(source.pk, destination.pk)
        event = source.events.get(action=TaxChatReviewEvent.ACTION_CREATED)
        self.assertEqual(event.review_id, source.pk)
        before = self._review_history_readback()
        self.assertGreaterEqual(len(before["events"]), 2)
        self.assertIn(operation, ("add", "set"))
        with self.assertRaises(TaxChatReviewAuditError):
            if operation == "add":
                destination.events.add(event)
            else:
                destination.events.set([event])
        self.assertEqual(self._review_history_readback(), before)

    def test_reverse_event_add_cannot_reparent_history(self) -> None:
        """The public reverse add helper must preserve exact existing history."""
        self._assert_reverse_event_reparent_denied("add")

    def test_reverse_event_set_cannot_reparent_history(self) -> None:
        """The public reverse set helper must preserve exact existing history."""
        self._assert_reverse_event_reparent_denied("set")

    def _assert_reverse_review_organization_denied(self, operation: str) -> None:
        """A foreign organization's public reverse helper cannot move a review."""
        review = self.create_actual_review()
        self.assertEqual(review.organization_id, self.org.pk)
        self.assertNotEqual(self.org.pk, self.other_org.pk)
        before = self._review_history_readback()
        self.assertGreater(len(before["requests"]), 0)
        self.assertIn(operation, ("add", "set"))
        with self.assertRaises(ValidationError):
            if operation == "add":
                self.other_org.chat_review_requests.add(review)
            else:
                self.other_org.chat_review_requests.set([review])
        self.assertEqual(self._review_history_readback(), before)

    def test_reverse_organization_add_cannot_move_review(self) -> None:
        """Reverse add must not bypass the review's immutable organization."""
        self._assert_reverse_review_organization_denied("add")

    def test_reverse_organization_set_cannot_move_review(self) -> None:
        """Reverse set must not bypass the review's immutable organization."""
        self._assert_reverse_review_organization_denied("set")

    def test_explicit_zero_pk_create_must_preserve_history(self) -> None:
        """Explicit pk=0 via Manager.create ditolak; riwayat tidak berubah."""
        review = self.create_actual_review()
        before = self._review_history_readback()
        self.assertGreater(len(before["events"]), 0)
        with self.assertRaises(ValidationError):
            TaxChatReviewEvent.objects.create(
                pk=0,
                review=review,
                actor=review.requester,
                action=TaxChatReviewEvent.ACTION_GUIDANCE,
                detail={"qa_marker": "zero-pk-original"},
            )
        self.assertEqual(self._review_history_readback(), before)
        self.assertFalse(TaxChatReviewEvent.objects.filter(pk=0).exists())
        control = TaxChatReviewEvent.objects.create(
            review=review,
            actor=review.requester,
            action=TaxChatReviewEvent.ACTION_GUIDANCE,
            detail={"qa_marker": "zero-pk-control"},
        )
        self.assertIsNotNone(control.pk)
        self.assertNotEqual(control.pk, 0)

    def test_explicit_zero_pk_instance_save_must_preserve_history(self) -> None:
        """Instance save dengan pk=0 eksplisit ditolak; riwayat tidak berubah."""
        review = self.create_actual_review()
        before = self._review_history_readback()
        self.assertGreater(len(before["events"]), 0)
        probe = TaxChatReviewEvent(
            pk=0,
            review=review,
            actor=review.requester,
            action=TaxChatReviewEvent.ACTION_GUIDANCE,
            detail={"qa_marker": "zero-pk-original"},
        )
        with self.assertRaises(ValidationError):
            probe.save()
        self.assertEqual(self._review_history_readback(), before)
        self.assertFalse(TaxChatReviewEvent.objects.filter(pk=0).exists())
        control = TaxChatReviewEvent(
            review=review,
            actor=review.requester,
            action=TaxChatReviewEvent.ACTION_GUIDANCE,
            detail={"qa_marker": "zero-pk-control"},
        )
        control.save()
        self.assertIsNotNone(control.pk)
        self.assertNotEqual(control.pk, 0)

    def _assert_existing_review_to_zero_org_denied(self, operation: str) -> None:
        """T1: review positif bersejarah tidak boleh pindah ke org pk=0."""
        review = self.create_actual_review()
        original_org_id = review.organization_id
        self.assertNotEqual(original_org_id, 0)
        self.assertTrue(review.events.exists())
        zero_org = Organization.objects.create(
            pk=0, name="Synthetic zero tenant QA"
        )
        self.assertEqual(zero_org.pk, 0)
        before = self._review_history_readback()
        self.assertGreater(len(before["requests"]), 0)
        self.assertGreater(len(before["events"]), 0)
        self.assertIn(operation, ("add", "set", "direct"))
        # NOTE: related-manager bulk=False wraps obj.save() in
        # atomic(savepoint=False); a denied save therefore marks the outer
        # TestCase transaction needs_rollback. The test-level savepoint below
        # is pure transaction hygiene so the post-denial readback can run;
        # the denial itself comes from the shared-kernel guard.
        with self.assertRaises(ValidationError):
            if operation == "add":
                with transaction.atomic():
                    zero_org.chat_review_requests.add(review, bulk=False)
            elif operation == "set":
                with transaction.atomic():
                    zero_org.chat_review_requests.set([review], bulk=False)
            else:
                review.organization = zero_org
                review.save()
        self.assertEqual(self._review_history_readback(), before)
        self.assertEqual(
            TaxChatReviewRequest.objects.get(pk=review.pk).organization_id,
            original_org_id,
        )

    def test_tenant_guard_target_zero_reverse_add_denied(self) -> None:
        """CE1 reverse add ke org 0 ditolak; request/event/audit utuh."""
        self._assert_existing_review_to_zero_org_denied("add")

    def test_tenant_guard_target_zero_reverse_set_denied(self) -> None:
        """CE1 reverse set ke org 0 ditolak; request/event/audit utuh."""
        self._assert_existing_review_to_zero_org_denied("set")

    def test_tenant_guard_target_zero_direct_save_denied(self) -> None:
        """CE1 direct save ke org 0 ditolak; request/event/audit utuh."""
        self._assert_existing_review_to_zero_org_denied("direct")

    def test_tenant_guard_same_org_resave_allowed(self) -> None:
        """Coverage: same-org resave positif tetap boleh (bukan over-block)."""
        review = self.create_actual_review()
        before = self._review_history_readback()
        review.note = "catatan same-org QA"
        review.save()
        self.assertEqual(
            TaxChatReviewRequest.objects.get(pk=review.pk).organization_id,
            self.org.pk,
        )
        self.assertGreater(
            len(self._review_history_readback()["events"]),
            0,
        )
        self.assertEqual(
            len(self._review_history_readback()["requests"]),
            len(before["requests"]),
        )

    def _make_zero_pk_review_with_history(self) -> tuple[TaxChatReviewRequest, int]:
        """Clone producer review to pk=0 (nonce baru) + guidance event."""
        source = self.create_actual_review()
        original_org_id = source.organization_id
        values = {
            field.attname: getattr(source, field.attname)
            for field in source._meta.concrete_fields
            if not field.primary_key
            and not getattr(field, "auto_now", False)
            and not getattr(field, "auto_now_add", False)
        }
        values["nonce"] = uuid.uuid4().hex
        zero_review = TaxChatReviewRequest.objects.create(pk=0, **values)
        self.assertEqual(zero_review.pk, 0)
        self.assertEqual(zero_review.organization_id, original_org_id)
        TaxChatReviewEvent.objects.create(
            review=zero_review,
            actor=zero_review.requester,
            action=TaxChatReviewEvent.ACTION_GUIDANCE,
            detail={"qa_marker": "zero-request-nonempty-control"},
        )
        self.assertTrue(zero_review.events.exists())
        return zero_review, original_org_id

    def _assert_zero_review_to_foreign_denied(self, operation: str) -> None:
        """T2: review pk=0 bersejarah tidak boleh pindah ke org positif asing."""
        zero_review, original_org_id = self._make_zero_pk_review_with_history()
        foreign = self.other_org
        self.assertNotEqual(original_org_id, foreign.pk)
        self.assertNotEqual(foreign.pk, 0)
        self.assertNotEqual(zero_review.pk, foreign.pk)
        before = self._review_history_readback()
        self.assertGreater(len(before["requests"]), 0)
        self.assertGreater(len(before["events"]), 0)
        self.assertIn(operation, ("add", "set", "direct"))
        with self.assertRaises(ValidationError):
            if operation == "add":
                with transaction.atomic():
                    foreign.chat_review_requests.add(zero_review, bulk=False)
            elif operation == "set":
                with transaction.atomic():
                    foreign.chat_review_requests.set([zero_review], bulk=False)
            else:
                zero_review.organization = foreign
                zero_review.save()
        self.assertEqual(self._review_history_readback(), before)
        self.assertEqual(
            TaxChatReviewRequest.objects.get(pk=0).organization_id,
            original_org_id,
        )

    def test_tenant_guard_source_zero_reverse_add_denied(self) -> None:
        """CE2 reverse add review pk=0 ke org asing ditolak; state utuh."""
        self._assert_zero_review_to_foreign_denied("add")

    def test_tenant_guard_source_zero_reverse_set_denied(self) -> None:
        """CE2 reverse set review pk=0 ke org asing ditolak; state utuh."""
        self._assert_zero_review_to_foreign_denied("set")

    def test_tenant_guard_source_zero_direct_save_denied(self) -> None:
        """CE2 direct save review pk=0 ke org asing ditolak; state utuh."""
        self._assert_zero_review_to_foreign_denied("direct")

    def test_tenant_guard_zero_pk_same_org_resave_allowed(self) -> None:
        """Coverage: resave same-org pk=0 tetap boleh (zero-ID valid)."""
        zero_review, original_org_id = self._make_zero_pk_review_with_history()
        before = self._review_history_readback()
        zero_review.note = "catatan same-org pk0 QA"
        zero_review.save()
        self.assertEqual(
            TaxChatReviewRequest.objects.get(pk=0).organization_id,
            original_org_id,
        )
        self.assertEqual(
            len(self._review_history_readback()["requests"]),
            len(before["requests"]),
        )

    def test_r9_unrelated_user_delete_preserves_nonempty_history(self) -> None:
        """M4a-r9: hapus user sintetis tak-terkait sukses; riwayat utuh."""
        self.create_actual_review()
        before = self._review_history_readback()
        self.assertGreater(len(before["events"]), 0)
        unrelated = get_user_model().objects.create_user(
            username="review-unrelated-r9"
        )
        unrelated_pk = unrelated.pk
        self.assertIsNotNone(unrelated_pk)
        self.assertTrue(get_user_model().objects.filter(pk=unrelated_pk).exists())
        self.assertFalse(
            TaxChatReviewEvent.objects.filter(actor=unrelated).exists()
        )
        unrelated.delete()
        self.assertFalse(
            get_user_model().objects.filter(pk=unrelated_pk).exists()
        )
        self.assertEqual(self._review_history_readback(), before)

    def test_r9_empty_event_queryset_update_noop_with_nonempty_history(
        self,
    ) -> None:
        """M4a-r9 admitted: filter kosong return0; riwayat global utuh."""
        self.create_actual_review()
        before = self._review_history_readback()
        self.assertGreater(len(before["events"]), 0)
        result = TaxChatReviewEvent.objects.filter(pk=-1).update(
            detail={"tampered": True}
        )
        self.assertEqual(result, 0)
        self.assertEqual(self._review_history_readback(), before)

    def test_r9_empty_actor_none_update_noop_with_nonempty_history(self) -> None:
        """M4a-r9 admitted: empty actor->None return0; riwayat utuh."""
        self.create_actual_review()
        before = self._review_history_readback()
        self.assertGreater(len(before["events"]), 0)
        probe_user = get_user_model().objects.create_user(
            username="review-empty-actor-r9"
        )
        self.assertFalse(
            TaxChatReviewEvent.objects.filter(actor=probe_user).exists()
        )
        result = TaxChatReviewEvent.objects.filter(actor=probe_user).update(
            actor=None
        )
        self.assertEqual(result, 0)
        self.assertEqual(self._review_history_readback(), before)
        probe_user.delete()
        self.assertEqual(self._review_history_readback(), before)

    def test_r9_none_event_queryset_update_noop_with_nonempty_history(self) -> None:
        """M4a-r9 admitted: none() return0 meski riwayat lain berisi."""
        self.create_actual_review()
        before = self._review_history_readback()
        self.assertGreater(len(before["events"]), 0)
        result = TaxChatReviewEvent.objects.none().update(detail={"tampered": True})
        self.assertEqual(result, 0)
        self.assertEqual(self._review_history_readback(), before)

    def test_r9_nonempty_event_actor_update_denied(self) -> None:
        """M4a-r9 denied: update actor nonempty ditolak; riwayat utuh."""
        review = self.create_actual_review()
        before = self._review_history_readback()
        self.assertGreater(len(before["events"]), 0)
        with self.assertRaises(TaxChatReviewAuditError):
            TaxChatReviewEvent.objects.filter(review=review).update(
                actor=self.outsider
            )
        self.assertEqual(self._review_history_readback(), before)

    def test_r9_nonempty_event_detail_update_denied(self) -> None:
        """M4a-r9 denied: update detail nonempty ditolak; riwayat utuh."""
        review = self.create_actual_review()
        before = self._review_history_readback()
        self.assertGreater(len(before["events"]), 0)
        with self.assertRaises(TaxChatReviewAuditError):
            TaxChatReviewEvent.objects.filter(review=review).update(
                detail={"tampered": True}
            )
        self.assertEqual(self._review_history_readback(), before)
