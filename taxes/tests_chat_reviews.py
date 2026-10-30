"""Permintaan pemeriksaan internal atas jawaban chat pajak (A55).

Alur: jawaban asisten yang tersimpan -> pratinjau eksplisit perawat
(requester) -> paket bertanda tangan -> kirim dengan konfirmasi ->
antrean + detail untuk peminta dan peninjau bernama -> catatan panduan
internal. BUKAN persetujuan pajak formal, pembayaran, pelaporan, atau
pengiriman eksternal otomatis.
"""

import json

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from core.models import Membership, Organization
from taxes.models import ChatMessage
from taxes.services import seed_tax_sources


@override_settings(OPENROUTER_API_KEY="")
class ChatReviewLinkRedTests(TestCase):
    """Tracer 1 (RED): jawaban asisten nyata menawarkan 'Minta pemeriksaan'."""

    @classmethod
    def setUpTestData(cls):
        cls.owner = get_user_model().objects.create_user(username="review-red-owner")
        cls.finance = get_user_model().objects.create_user(
            username="review-red-finance"
        )
        cls.org = Organization.objects.create(name="PT Tinjau Merah Sintetis")
        Membership.objects.create(
            user=cls.owner, organization=cls.org, role="owner"
        )
        Membership.objects.create(
            user=cls.finance, organization=cls.org, role="finance"
        )
        seed_tax_sources(
            reviewed_by="Pengulas pengetahuan sintetis",
            review_reference="Fixture tinjauan sumber sintetis",
        )

    def setUp(self):
        self.client.force_login(self.owner)

    def test_jawaban_asisten_menawarkan_tautan_minta_pemeriksaan(self):
        """Chat nyata menyimpan jawaban; halaman chat membuka minta pemeriksaan."""
        chat_response = self.client.post(
            reverse("taxes:chat_api"),
            data=json.dumps({"message": "Apa bedanya PPh 23 dan PP 23?"}),
            content_type="application/json",
        )
        self.assertEqual(chat_response.status_code, 200)
        payload = chat_response.json()
        self.assertIn("message_id", payload)
        assistant = ChatMessage.objects.get(
            pk=payload["message_id"], role="assistant"
        )
        self.assertTrue(assistant.content.strip())

        history = self.client.get(
            reverse("taxes:conversation_api", args=[payload["conversation_id"]])
        )
        self.assertEqual(history.status_code, 200)
        items = history.json()["messages"]
        assistant_items = [item for item in items if item["role"] == "assistant"]
        self.assertTrue(assistant_items)
        self.assertIn("id", assistant_items[0])

        page = self.client.get(reverse("taxes:chat"))
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, "Minta pemeriksaan")
        self.assertContains(page, "data-review-new-url")

        import pathlib

        app_js = (
            pathlib.Path(__file__).resolve().parent.parent
            / "static"
            / "app.js"
        ).read_text(encoding="utf-8")
        self.assertIn("Minta pemeriksaan", app_js)
        self.assertIn("message.message_id", app_js)
        self.assertIn("message.id", app_js)
        self.assertIn("reviewNewUrl", app_js)
        self.assertIn("window.location.origin", app_js)
        self.assertIn("chat-review-link", app_js)
