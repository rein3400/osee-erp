"""Unit tests for offline deploy readiness validator (Domain/Caddy, OpenRouter, S3/R2)."""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.check_deploy_readiness import validate_readiness

ROOT = Path(__file__).resolve().parents[1]
CADDYFILE = ROOT / "deploy" / "Caddyfile"


class DeployReadinessTests(unittest.TestCase):
    def _base_env(self) -> dict[str, str]:
        return {
            "APP_DOMAIN": "erp.osee.co.id",
            "ACME_EMAIL": "ops@osee.co.id",
            "OSEE_TRUSTED_PROXY_IP": "172.30.77.10",
            "OPENROUTER_PRIVATE_CONTEXT_ENABLED": "0",
            "BACKUP_S3_ENDPOINT": "https://r2-account.r2.cloudflarestorage.com",
            "BACKUP_S3_BUCKET": "osee-erp-backups",
            "BACKUP_S3_REGION": "auto",
        }

    def _populate_secrets(self, folder: Path, names: tuple[str, ...]):
        for name in names:
            (folder / name).write_text("synthetic-nonempty-value\n", encoding="utf-8")

    def test_valid_production_config_passes_with_zero_errors(self):
        with TemporaryDirectory() as tmp:
            secrets_dir = Path(tmp)
            self._populate_secrets(
                secrets_dir,
                (
                    "django-secret",
                    "otp-key",
                    "postgres-password",
                    "backup-encryption-key",
                    "backup-s3-access-key",
                    "backup-s3-secret-key",
                ),
            )
            res = validate_readiness(
                env=self._base_env(),
                caddyfile_path=CADDYFILE,
                secrets_dir=secrets_dir,
                strict_production=True,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["warnings"], [])

    def test_rejects_preview_sslip_and_invalid_domains_in_strict_production(self):
        for bad_domain in ("erp.example.invalid", "osee-preview.43.134.101.230.sslip.io", "*.osee.co.id"):
            env = self._base_env()
            env["APP_DOMAIN"] = bad_domain
            res = validate_readiness(
                env=env, caddyfile_path=CADDYFILE, strict_production=True
            )
            self.assertFalse(res["ok"], f"Expected rejection for {bad_domain}")

    def test_rejects_incomplete_openrouter_or_private_tax_flag(self):
        env = self._base_env()
        env["OPENROUTER_PRIVATE_CONTEXT_ENABLED"] = "1"
        res = validate_readiness(env=env, caddyfile_path=CADDYFILE)
        self.assertFalse(res["ok"])

        env2 = self._base_env()
        env2["OPENROUTER_MODEL"] = "google/gemini-2.5-flash"
        env2["OPENROUTER_PROVIDER"] = "google"
        env2["OPENROUTER_MAX_REQUEST_COST_USD"] = "0"
        res2 = validate_readiness(env=env2, caddyfile_path=CADDYFILE)
        self.assertFalse(res2["ok"])

        with TemporaryDirectory() as tmp:
            secrets_dir = Path(tmp)
            self._populate_secrets(
                secrets_dir,
                (
                    "django-secret",
                    "otp-key",
                    "postgres-password",
                    "backup-encryption-key",
                    "backup-s3-access-key",
                    "backup-s3-secret-key",
                    "openrouter-api-key",
                ),
            )
            env3 = self._base_env()
            env3.update(
                {
                    "OPENROUTER_MODEL": "google/gemini-2.5-flash",
                    "OPENROUTER_PROVIDER": "google",
                    "OPENROUTER_MONTHLY_BUDGET_USD": "5",
                    "OPENROUTER_MAX_REQUEST_COST_USD": "0.05",
                }
            )
            res3 = validate_readiness(
                env=env3, caddyfile_path=CADDYFILE, secrets_dir=secrets_dir
            )
            self.assertTrue(res3["ok"], res3)

    def test_rejects_non_https_s3_endpoint(self):
        env = self._base_env()
        env["BACKUP_S3_ENDPOINT"] = "http://insecure.example.com"
        res = validate_readiness(env=env, caddyfile_path=CADDYFILE)
        self.assertFalse(res["ok"])


if __name__ == "__main__":
    unittest.main()
