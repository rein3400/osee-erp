"""Tests for encrypted S3/R2 off-host backup transport using loopback HTTP server."""

from __future__ import annotations

import hashlib
import http.server
import sqlite3
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import backup, backup_offhost


class _MemoryS3Handler(http.server.BaseHTTPRequestHandler):
    store: dict[str, bytes] = {}
    auth_headers: list[str] = []

    def log_message(self, format, *args):
        return

    def do_PUT(self):
        auth = self.headers.get("Authorization", "")
        self.__class__.auth_headers.append(auth)
        if not auth.startswith("AWS4-HMAC-SHA256 "):
            self.send_response(403)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        expected_sha = self.headers.get("X-Amz-Content-Sha256", "")
        if hashlib.sha256(body).hexdigest() != expected_sha:
            self.send_response(400)
            self.end_headers()
            return
        self.__class__.store[self.path] = body
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("AWS4-HMAC-SHA256 "):
            self.send_response(403)
            self.end_headers()
            return
        data = self.__class__.store.get(self.path)
        if data is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class BackupOffhostTests(unittest.TestCase):
    def _create_sample_backup(self, root: Path) -> Path:
        db = root / "source.sqlite3"
        media = root / "media"
        media.mkdir()
        (media / "doc.txt").write_text("Bukti pajak privat", encoding="utf-8")
        con = sqlite3.connect(db)
        con.execute("CREATE TABLE ledger (id INTEGER PRIMARY KEY, amount TEXT)")
        con.execute("INSERT INTO ledger VALUES (1, '44219797.00')")
        con.commit()
        con.close()
        archive = root / "osee-backup.zip"
        backup.create_backup(
            output=archive, media_root=media, sqlite_path=db, quiesced=True
        )
        return archive

    def test_encrypt_decrypt_roundtrip_and_tamper_rejection(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self._create_sample_backup(root)
            key_file = root / "backup.key"
            key_file.write_text(backup_offhost.generate_key(), encoding="utf-8")
            wrong_key = root / "wrong.key"
            wrong_key.write_text(backup_offhost.generate_key(), encoding="utf-8")

            enc = root / "osee-backup.zip.enc"
            meta = backup_offhost.encrypt_archive(
                archive_path=archive, output_path=enc, key_file=key_file
            )
            self.assertTrue(enc.is_file())
            self.assertTrue(Path(meta["manifest_path"]).is_file())

            # Wrong key fails closed
            with self.assertRaises(ValueError):
                backup_offhost.decrypt_archive(
                    encrypted_path=enc,
                    output_path=root / "bad-key.zip",
                    key_file=wrong_key,
                )

            # Tampered ciphertext fails closed
            tampered = root / "tampered.zip.enc"
            raw = bytearray(enc.read_bytes())
            raw[-1] ^= 0xFF
            tampered.write_bytes(bytes(raw))
            with self.assertRaises(ValueError):
                backup_offhost.decrypt_archive(
                    encrypted_path=tampered,
                    output_path=root / "bad-tamper.zip",
                    key_file=key_file,
                )

            # Valid decrypt + restore to empty target succeeds
            decrypted = root / "decrypted.zip"
            dec_meta = backup_offhost.decrypt_archive(
                encrypted_path=enc,
                output_path=decrypted,
                key_file=key_file,
                expected_ciphertext_sha256=meta["ciphertext_sha256"],
            )
            self.assertTrue(dec_meta["verified"])
            restored_db = root / "restored" / "db.sqlite3"
            restored_media = root / "restored" / "media"
            res = backup.restore_backup(
                archive_path=decrypted,
                media_root=restored_media,
                sqlite_path=restored_db,
            )
            self.assertTrue(res["restored"])
            con = sqlite3.connect(restored_db)
            val = con.execute("SELECT amount FROM ledger WHERE id=1").fetchone()[0]
            con.close()
            self.assertEqual(val, "44219797.00")

    def test_s3v4_loopback_upload_readback_and_download_verify(self):
        _MemoryS3Handler.store = {}
        _MemoryS3Handler.auth_headers = []
        server = http.server.HTTPServer(("127.0.0.1", 0), _MemoryS3Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = self._create_sample_backup(root)
                key_file = root / "backup.key"
                key_file.write_text(backup_offhost.generate_key(), encoding="utf-8")
                s3_cfg = {
                    "endpoint": f"http://127.0.0.1:{port}",
                    "bucket": "osee-backups",
                    "region": "auto",
                    "access_key": "SYNTHETIC_ACCESS",
                    "secret_key": "SYNTHETIC_SECRET",
                }
                up = backup_offhost.upload_encrypted_backup(
                    archive_path=archive,
                    key_file=key_file,
                    object_key="2026/11/osee-20261127.zip.enc",
                    s3_config=s3_cfg,
                )
                self.assertTrue(up["uploaded"])
                self.assertTrue(up["readback_verified"])
                self.assertIn("/osee-backups/2026/11/osee-20261127.zip.enc", _MemoryS3Handler.store)

                dl_archive = root / "from-r2.zip"
                dl = backup_offhost.download_and_verify_backup(
                    object_key="2026/11/osee-20261127.zip.enc",
                    output_archive=dl_archive,
                    key_file=key_file,
                    s3_config=s3_cfg,
                    expected_ciphertext_sha256=up["ciphertext_sha256"],
                )
                self.assertTrue(dl["verified"])
                self.assertEqual(dl["plaintext_sha256"], up["plaintext_sha256"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
