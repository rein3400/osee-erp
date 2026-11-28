"""Offline deployment readiness preflight for Domain/Caddy, OpenRouter, and Off-host Backup.

Read-only validator: never calls external APIs, never prints secret values,
and never modifies any live server or file.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path

DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
NON_PRODUCTION_SUFFIXES = (".invalid", ".local", ".localhost", ".sslip.io", ".nip.io")


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.strip().strip("'\"")
    return values


def _positive_decimal(raw: str) -> Decimal | None:
    try:
        val = Decimal(raw)
        return val if val.is_finite() and val > 0 else None
    except (InvalidOperation, ValueError):
        return None


def validate_readiness(
    *,
    env: dict[str, str],
    caddyfile_path: Path,
    secrets_dir: Path | None = None,
    strict_production: bool = True,
) -> dict:
    errors: list[str] = []
    warnings: list[str] = []

    # 1. Domain, email, proxy trust, Caddyfile
    domain = env.get("APP_DOMAIN", "").strip().lower()
    if not domain or "*" in domain or not DOMAIN_RE.fullmatch(domain):
        errors.append("APP_DOMAIN harus berupa hostname publik yang valid tanpa wildcard.")
    elif strict_production and any(domain.endswith(suf) for suf in NON_PRODUCTION_SUFFIXES):
        errors.append(
            f"APP_DOMAIN '{domain}' masih memakai domain contoh/preview; gunakan domain resmi perusahaan untuk produksi."
        )

    acme_email = env.get("ACME_EMAIL", "").strip()
    if not EMAIL_RE.fullmatch(acme_email) or (
        strict_production and acme_email.lower().endswith(".invalid")
    ):
        errors.append("ACME_EMAIL harus berupa alamat email operasional yang valid.")

    proxy_ip = env.get("OSEE_TRUSTED_PROXY_IP", "172.30.77.10").strip()
    try:
        ipaddress.ip_address(proxy_ip)
    except ValueError:
        errors.append("OSEE_TRUSTED_PROXY_IP harus berupa alamat IP tunggal yang valid (bukan '*').")

    caddy_text = Path(caddyfile_path).read_text(encoding="utf-8")
    if "/ready/" not in caddy_text or "/health/" not in caddy_text or "respond @internal 404" not in caddy_text:
        errors.append("Caddyfile wajib memblokir akses publik ke /health/ dan /ready/ dengan 404.")
    if "reverse_proxy app:8000" not in caddy_text:
        errors.append("Caddyfile harus mengarahkan reverse_proxy ke app:8000.")

    # 2. Required base secrets (check presence & non-empty without ever printing values)
    if secrets_dir is not None:
        for secret_name in ("django-secret", "otp-key", "postgres-password"):
            sf = Path(secrets_dir) / secret_name
            if not sf.is_file() or not sf.read_text(encoding="utf-8").strip():
                errors.append(f"Secret wajib belum terisi: {secret_name}")

    # 3. OpenRouter Tax Chat config
    if env.get("OPENROUTER_PRIVATE_CONTEXT_ENABLED", "0") not in {"", "0"}:
        errors.append(
            "OPENROUTER_PRIVATE_CONTEXT_ENABLED harus 0; konteks privat belum diaktifkan untuk Tax Chat."
        )
    tax_model = env.get("OPENROUTER_MODEL", "").strip()
    tax_provider = env.get("OPENROUTER_PROVIDER", "").strip()
    tax_max_cost = _positive_decimal(env.get("OPENROUTER_MAX_REQUEST_COST_USD", "0"))
    tax_monthly = _positive_decimal(env.get("OPENROUTER_MONTHLY_BUDGET_USD", "0"))
    tax_ai_requested = bool(tax_model or tax_provider or tax_max_cost)
    if tax_ai_requested:
        if not (tax_model and tax_provider):
            errors.append("Tax OpenRouter memerlukan OPENROUTER_MODEL dan OPENROUTER_PROVIDER sekaligus.")
        if not tax_max_cost or not tax_monthly:
            errors.append("Tax OpenRouter memerlukan batas positif OPENROUTER_MAX_REQUEST_COST_USD dan OPENROUTER_MONTHLY_BUDGET_USD.")
        if secrets_dir is not None:
            kf = Path(secrets_dir) / "openrouter-api-key"
            if not kf.is_file() or not kf.read_text(encoding="utf-8").strip():
                errors.append("Tax OpenRouter aktif tetapi file secret openrouter-api-key masih kosong.")

    # 4. OpenRouter Director / Marketing Adviser config
    dir_approved = env.get("DIRECTOR_AI_ENDPOINT_APPROVED", "0") == "1"
    dir_private = env.get("DIRECTOR_AI_PRIVATE_AGGREGATES_ENABLED", "0") == "1"
    mkt_private = env.get("MARKETING_AI_PRIVATE_AGGREGATES_ENABLED", "0") == "1"
    dir_model = env.get("DIRECTOR_OPENROUTER_MODEL", "").strip()
    dir_provider = env.get("DIRECTOR_OPENROUTER_PROVIDER", "").strip()
    dir_max_cost = _positive_decimal(env.get("DIRECTOR_AI_MAX_REQUEST_COST_USD", "0"))
    dir_monthly = _positive_decimal(env.get("DIRECTOR_AI_MONTHLY_BUDGET_USD", "0"))
    dir_user_monthly = _positive_decimal(env.get("DIRECTOR_AI_USER_MONTHLY_BUDGET_USD", "0"))
    if dir_approved or dir_private or mkt_private:
        if not (dir_approved and dir_private):
            errors.append(
                "Director/Marketing AI eksternal memerlukan DIRECTOR_AI_ENDPOINT_APPROVED=1 dan DIRECTOR_AI_PRIVATE_AGGREGATES_ENABLED=1."
            )
        if not (dir_model and dir_provider and dir_max_cost and dir_monthly and dir_user_monthly):
            errors.append(
                "Director AI aktif memerlukan model, provider, max request cost, monthly budget, dan user monthly budget positif."
            )
        if secrets_dir is not None:
            dkf = Path(secrets_dir) / "director-openrouter-api-key"
            if not dkf.is_file() or not dkf.read_text(encoding="utf-8").strip():
                errors.append("Director OpenRouter aktif tetapi file secret director-openrouter-api-key kosong.")

    # 5. Off-host S3/R2 Backup config (optional; strict check when enabled)
    s3_endpoint = env.get("BACKUP_S3_ENDPOINT", "").strip()
    s3_bucket = env.get("BACKUP_S3_BUCKET", "").strip()
    s3_region = env.get("BACKUP_S3_REGION", "").strip()
    if s3_endpoint or s3_bucket:
        if not (s3_endpoint.startswith("https://") and s3_bucket and s3_region):
            errors.append(
                "Konfigurasi backup off-host memerlukan BACKUP_S3_ENDPOINT (https://), BACKUP_S3_BUCKET, dan BACKUP_S3_REGION."
            )
        if secrets_dir is not None:
            for sname in ("backup-encryption-key", "backup-s3-access-key", "backup-s3-secret-key"):
                sf = Path(secrets_dir) / sname
                if not sf.is_file() or not sf.read_text(encoding="utf-8").strip():
                    errors.append(f"Backup off-host aktif tetapi secret belum terisi: {sname}")
    elif strict_production:
        warnings.append(
            "BACKUP_S3_ENDPOINT / BACKUP_S3_BUCKET belum dikonfigurasi; backup satu disk VPS belum cukup untuk disaster recovery."
        )

    return {
        "ok": not errors,
        "strict_production": strict_production,
        "errors": errors,
        "warnings": warnings,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, required=True)
    parser.add_argument("--caddyfile", type=Path, default=Path("deploy/Caddyfile"))
    parser.add_argument("--secrets-dir", type=Path, default=None)
    parser.add_argument(
        "--allow-preview-domain",
        action="store_true",
        help="Izinkan domain preview seperti *.sslip.io (bukan produksi).",
    )
    args = parser.parse_args()
    result = validate_readiness(
        env=parse_env_file(args.env_file),
        caddyfile_path=args.caddyfile,
        secrets_dir=args.secrets_dir,
        strict_production=not args.allow_preview_domain,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if not result["ok"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
