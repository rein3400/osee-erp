"""Encrypted off-host S3/R2-compatible backup transport built over scripts/backup.py.

Zero extra runtime dependencies: uses `cryptography` (AES-256-GCM authenticated
encryption) and stdlib AWS Signature V4 (`S3v4`) compatible with Cloudflare R2,
AWS S3, Backblaze B2, and MinIO.

Never prints secret keys, never mutates the live database, and always verifies
both ciphertext SHA-256 and plaintext backup integrity (`backup.verify_backup`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import backup as core_backup

MAGIC = b"OSEEBK01"
NONCE_BYTES = 12
KEY_BYTES = 32
MAX_ENCRYPTED_BYTES = core_backup.MAX_ARCHIVE_BYTES + 1024 * 1024


def generate_key() -> str:
    """Return a URL-safe base64 256-bit AES-GCM key string (never log this)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(KEY_BYTES)).decode("ascii")


def load_key(key_file: Path) -> bytes:
    raw_text = Path(key_file).read_text(encoding="utf-8").strip()
    try:
        key = base64.urlsafe_b64decode(raw_text.encode("ascii"))
    except Exception as exc:
        raise ValueError("Backup encryption key is not valid base64.") from exc
    if len(key) != KEY_BYTES:
        raise ValueError(f"Backup encryption key must decode to exactly {KEY_BYTES} bytes.")
    return key


def encrypt_archive(*, archive_path: Path, output_path: Path, key_file: Path) -> dict:
    """Verify a backup archive, encrypt it with AES-256-GCM, and write a manifest."""
    archive_path = Path(archive_path).resolve()
    output_path = Path(output_path).resolve()
    if output_path.exists():
        raise ValueError("Encrypted output path already exists; refusing overwrite.")
    manifest_info = core_backup.verify_backup(archive_path)
    key = load_key(key_file)
    plaintext = archive_path.read_bytes()
    plaintext_sha256 = hashlib.sha256(plaintext).hexdigest()
    nonce = secrets.token_bytes(NONCE_BYTES)
    aad = json.dumps(
        {
            "format": "osee-offhost-v1",
            "engine": manifest_info["engine"],
            "plaintext_sha256": plaintext_sha256,
        },
        sort_keys=True,
    ).encode("utf-8")
    aad_len = len(aad).to_bytes(4, "big")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    blob = MAGIC + nonce + aad_len + aad + ciphertext
    ciphertext_sha256 = hashlib.sha256(blob).hexdigest()

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("xb") as stream:
        stream.write(blob)
    output_path.chmod(0o600)

    sidecar = {
        "format": "osee-offhost-v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "engine": manifest_info["engine"],
        "files_in_backup": len(manifest_info["files"]),
        "plaintext_bytes": len(plaintext),
        "plaintext_sha256": plaintext_sha256,
        "ciphertext_bytes": len(blob),
        "ciphertext_sha256": ciphertext_sha256,
    }
    sidecar_path = Path(str(output_path) + ".manifest.json")
    with sidecar_path.open("x", encoding="utf-8") as stream:
        json.dump(sidecar, stream, indent=2, sort_keys=True)
    sidecar_path.chmod(0o600)
    return {
        "encrypted_path": str(output_path),
        "manifest_path": str(sidecar_path),
        **sidecar,
    }


def decrypt_archive(
    *,
    encrypted_path: Path,
    output_path: Path,
    key_file: Path,
    expected_ciphertext_sha256: str = "",
) -> dict:
    """Verify ciphertext digest, decrypt AES-256-GCM archive, and run backup.verify_backup."""
    encrypted_path = Path(encrypted_path).resolve()
    output_path = Path(output_path).resolve()
    if output_path.exists():
        raise ValueError("Decrypted output path already exists; refusing overwrite.")
    blob = encrypted_path.read_bytes()
    if len(blob) > MAX_ENCRYPTED_BYTES or len(blob) < len(MAGIC) + NONCE_BYTES + 4 + 16:
        raise ValueError("Encrypted archive size is invalid.")
    actual_ct_sha = hashlib.sha256(blob).hexdigest()
    if expected_ciphertext_sha256 and not hmac.compare_digest(
        actual_ct_sha, expected_ciphertext_sha256.strip().lower()
    ):
        raise ValueError("Ciphertext SHA-256 mismatch before decryption.")
    if not blob.startswith(MAGIC):
        raise ValueError("Unsupported encrypted archive header.")
    pos = len(MAGIC)
    nonce = blob[pos : pos + NONCE_BYTES]
    pos += NONCE_BYTES
    aad_len = int.from_bytes(blob[pos : pos + 4], "big")
    pos += 4
    if aad_len > 65536 or pos + aad_len + 16 > len(blob):
        raise ValueError("Corrupted encrypted archive metadata.")
    aad = blob[pos : pos + aad_len]
    ciphertext = blob[pos + aad_len :]

    key = load_key(key_file)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ValueError("Decryption failed: wrong key or tampered archive.") from exc

    meta = json.loads(aad.decode("utf-8"))
    actual_pt_sha = hashlib.sha256(plaintext).hexdigest()
    if not hmac.compare_digest(actual_pt_sha, meta["plaintext_sha256"]):
        raise ValueError("Decrypted plaintext SHA-256 mismatch.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("xb") as stream:
        stream.write(plaintext)
    output_path.chmod(0o600)
    try:
        verified = core_backup.verify_backup(output_path)
    except Exception:
        output_path.unlink(missing_ok=True)
        raise
    return {
        "archive_path": str(output_path),
        "engine": verified["engine"],
        "files": len(verified["files"]),
        "plaintext_sha256": actual_pt_sha,
        "ciphertext_sha256": actual_ct_sha,
        "verified": True,
    }


def _sign_s3v4(
    *,
    method: str,
    endpoint: str,
    bucket: str,
    object_key: str,
    region: str,
    access_key: str,
    secret_key: str,
    payload_sha256: str,
    content_type: str = "",
    now: datetime | None = None,
) -> tuple[str, dict[str, str]]:
    """Build AWS Signature V4 path-style request URL and signed headers."""
    parsed = urllib.parse.urlsplit(endpoint.rstrip("/"))
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("S3 endpoint must be a valid http(s) URL.")
    clean_key = object_key.lstrip("/")
    if not clean_key or ".." in clean_key.split("/"):
        raise ValueError("Invalid S3 object key.")
    base_path = parsed.path.rstrip("/")
    canonical_uri = urllib.parse.quote(f"{base_path}/{bucket}/{clean_key}", safe="/-_.~")
    url = f"{parsed.scheme}://{parsed.netloc}{canonical_uri}"

    utc_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    amz_date = utc_now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = utc_now.strftime("%Y%m%d")

    headers = {
        "host": parsed.netloc,
        "x-amz-content-sha256": payload_sha256,
        "x-amz-date": amz_date,
    }
    if content_type:
        headers["content-type"] = content_type

    signed_keys = sorted(headers.keys())
    canonical_headers = "".join(f"{k}:{headers[k].strip()}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    canonical_request = "\n".join(
        [method.upper(), canonical_uri, "", canonical_headers, signed_headers, payload_sha256]
    )
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    def _hmac(key_bytes: bytes, msg: str) -> bytes:
        return hmac.new(key_bytes, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "s3")
    k_signing = _hmac(k_service, "aws4_request")
    signature = hmac.new(
        k_signing, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    out_headers = {
        "X-Amz-Content-Sha256": payload_sha256,
        "X-Amz-Date": amz_date,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }
    if content_type:
        out_headers["Content-Type"] = content_type
    return url, out_headers


def _read_s3_config(args) -> dict[str, str]:
    endpoint = args.endpoint or os.environ.get("BACKUP_S3_ENDPOINT", "")
    bucket = args.bucket or os.environ.get("BACKUP_S3_BUCKET", "")
    region = args.region or os.environ.get("BACKUP_S3_REGION", "auto")
    access_key = os.environ.get("BACKUP_S3_ACCESS_KEY", "")
    secret_key = os.environ.get("BACKUP_S3_SECRET_KEY", "")
    if os.environ.get("BACKUP_S3_ACCESS_KEY_FILE"):
        access_key = Path(os.environ["BACKUP_S3_ACCESS_KEY_FILE"]).read_text(encoding="utf-8").strip()
    if os.environ.get("BACKUP_S3_SECRET_KEY_FILE"):
        secret_key = Path(os.environ["BACKUP_S3_SECRET_KEY_FILE"]).read_text(encoding="utf-8").strip()
    if not all([endpoint, bucket, region, access_key, secret_key]):
        raise ValueError(
            "Incomplete S3/R2 configuration (endpoint, bucket, region, access key, secret key required)."
        )
    return {
        "endpoint": endpoint,
        "bucket": bucket,
        "region": region,
        "access_key": access_key,
        "secret_key": secret_key,
    }


def upload_encrypted_backup(
    *,
    archive_path: Path,
    key_file: Path,
    object_key: str,
    s3_config: dict[str, str],
    verify_readback: bool = True,
    timeout: int = 120,
) -> dict:
    """Verify, encrypt, upload to S3/R2, and verify readback SHA-256."""
    with TemporaryDirectory(prefix="osee-offhost-up-") as tmp:
        enc_path = Path(tmp) / "backup.zip.enc"
        meta = encrypt_archive(
            archive_path=archive_path, output_path=enc_path, key_file=key_file
        )
        data = enc_path.read_bytes()
        ct_sha = meta["ciphertext_sha256"]
        url, headers = _sign_s3v4(
            method="PUT",
            endpoint=s3_config["endpoint"],
            bucket=s3_config["bucket"],
            object_key=object_key,
            region=s3_config["region"],
            access_key=s3_config["access_key"],
            secret_key=s3_config["secret_key"],
            payload_sha256=ct_sha,
            content_type="application/octet-stream",
        )
        req = urllib.request.Request(url, data=data, headers=headers, method="PUT")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status not in (200, 201, 204):
                raise RuntimeError(f"S3 upload returned HTTP {resp.status}.")

        readback_verified = False
        if verify_readback:
            empty_sha = hashlib.sha256(b"").hexdigest()
            get_url, get_headers = _sign_s3v4(
                method="GET",
                endpoint=s3_config["endpoint"],
                bucket=s3_config["bucket"],
                object_key=object_key,
                region=s3_config["region"],
                access_key=s3_config["access_key"],
                secret_key=s3_config["secret_key"],
                payload_sha256=empty_sha,
            )
            get_req = urllib.request.Request(get_url, headers=get_headers, method="GET")
            with urllib.request.urlopen(get_req, timeout=timeout) as resp:
                remote_bytes = resp.read()
            if not hmac.compare_digest(hashlib.sha256(remote_bytes).hexdigest(), ct_sha):
                raise RuntimeError("Uploaded off-host object readback SHA-256 mismatch.")
            readback_verified = True

    return {
        "uploaded": True,
        "bucket": s3_config["bucket"],
        "object_key": object_key,
        "plaintext_sha256": meta["plaintext_sha256"],
        "ciphertext_sha256": ct_sha,
        "ciphertext_bytes": meta["ciphertext_bytes"],
        "readback_verified": readback_verified,
    }


def download_and_verify_backup(
    *,
    object_key: str,
    output_archive: Path,
    key_file: Path,
    s3_config: dict[str, str],
    expected_ciphertext_sha256: str = "",
    timeout: int = 120,
) -> dict:
    """Download encrypted backup from S3/R2, decrypt, and verify archive integrity."""
    empty_sha = hashlib.sha256(b"").hexdigest()
    url, headers = _sign_s3v4(
        method="GET",
        endpoint=s3_config["endpoint"],
        bucket=s3_config["bucket"],
        object_key=object_key,
        region=s3_config["region"],
        access_key=s3_config["access_key"],
        secret_key=s3_config["secret_key"],
        payload_sha256=empty_sha,
    )
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        blob = resp.read()
    with TemporaryDirectory(prefix="osee-offhost-dl-") as tmp:
        enc_path = Path(tmp) / "downloaded.zip.enc"
        enc_path.write_bytes(blob)
        return decrypt_archive(
            encrypted_path=enc_path,
            output_path=output_archive,
            key_file=key_file,
            expected_ciphertext_sha256=expected_ciphertext_sha256,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)

    p_gen = sub.add_parser("keygen", help="Write a new 256-bit backup encryption key file.")
    p_gen.add_argument("key_file", type=Path)

    p_enc = sub.add_parser("encrypt", help="Verify and encrypt a local backup archive.")
    p_enc.add_argument("archive", type=Path)
    p_enc.add_argument("output", type=Path)
    p_enc.add_argument("--key-file", type=Path, required=True)

    p_dec = sub.add_parser("decrypt", help="Decrypt and verify a local encrypted backup.")
    p_dec.add_argument("encrypted", type=Path)
    p_dec.add_argument("output", type=Path)
    p_dec.add_argument("--key-file", type=Path, required=True)
    p_dec.add_argument("--expected-sha256", default="")

    p_up = sub.add_parser("upload", help="Encrypt, upload to S3/R2, and verify readback.")
    p_up.add_argument("archive", type=Path)
    p_up.add_argument("--object-key", required=True)
    p_up.add_argument("--key-file", type=Path, required=True)
    p_up.add_argument("--endpoint", default="")
    p_up.add_argument("--bucket", default="")
    p_up.add_argument("--region", default="")

    p_dl = sub.add_parser(
        "download-verify", help="Download encrypted backup from S3/R2, decrypt, and verify."
    )
    p_dl.add_argument("--object-key", required=True)
    p_dl.add_argument("output", type=Path)
    p_dl.add_argument("--key-file", type=Path, required=True)
    p_dl.add_argument("--expected-sha256", default="")
    p_dl.add_argument("--endpoint", default="")
    p_dl.add_argument("--bucket", default="")
    p_dl.add_argument("--region", default="")

    args = parser.parse_args()
    if args.action == "keygen":
        path = args.key_file.resolve()
        if path.exists():
            raise SystemExit("Refusing to overwrite existing key file.")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as stream:
            stream.write(generate_key() + "\n")
        path.chmod(0o600)
        print(json.dumps({"created": True, "key_file": str(path)}))
    elif args.action == "encrypt":
        print(
            json.dumps(
                encrypt_archive(
                    archive_path=args.archive, output_path=args.output, key_file=args.key_file
                )
            )
        )
    elif args.action == "decrypt":
        print(
            json.dumps(
                decrypt_archive(
                    encrypted_path=args.encrypted,
                    output_path=args.output,
                    key_file=args.key_file,
                    expected_ciphertext_sha256=args.expected_sha256,
                )
            )
        )
    elif args.action == "upload":
        print(
            json.dumps(
                upload_encrypted_backup(
                    archive_path=args.archive,
                    key_file=args.key_file,
                    object_key=args.object_key,
                    s3_config=_read_s3_config(args),
                )
            )
        )
    elif args.action == "download-verify":
        print(
            json.dumps(
                download_and_verify_backup(
                    object_key=args.object_key,
                    output_archive=args.output,
                    key_file=args.key_file,
                    s3_config=_read_s3_config(args),
                    expected_ciphertext_sha256=args.expected_sha256,
                )
            )
        )


if __name__ == "__main__":
    main()
