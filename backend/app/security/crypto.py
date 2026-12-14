"""Cryptographic primitives: Argon2id hashing, Fernet MFA secret encryption, CSPRNG tokens, and CSRF."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet

from app.core.config import get_settings

# OWASP-aligned Argon2id configuration (64 MiB memory, 2 iterations, 2 lanes)
_argon2_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Precomputed dummy Argon2id hash to equalize timing when username/email does not exist
_DUMMY_HASH = _argon2_hasher.hash("sentinel_constant_time_dummy_password_guard")


def hash_secret(raw_secret: str) -> str:
    """Hash a password or token secret using Argon2id."""
    return _argon2_hasher.hash(raw_secret)


def verify_secret(raw_secret: str, secret_hash: str) -> bool:
    """Verify a plaintext secret against an Argon2id hash."""
    try:
        return bool(_argon2_hasher.verify(secret_hash, raw_secret))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_dummy_secret(raw_secret: str) -> None:
    """Perform a dummy Argon2id verification to mitigate timing-based user enumeration."""
    verify_secret(raw_secret, _DUMMY_HASH)


def generate_structured_token() -> tuple[str, str, str]:
    """Create `<token_id>.<random_secret>` and return `(token_id, composite_token, argon2_hash)`.

    Lookup uses `token_id` (UUID4) while `random_secret` is verified against `argon2_hash`,
    guaranteeing zero plaintext token persistence in the database.
    """
    import uuid

    token_id = str(uuid.uuid4())
    secret_part = secrets.token_urlsafe(32)
    composite = f"{token_id}.{secret_part}"
    return token_id, composite, hash_secret(secret_part)


def split_structured_token(composite_token: str) -> tuple[str, str] | None:
    """Split `<token_id>.<random_secret>` safely."""
    if not composite_token or "." not in composite_token:
        return None
    parts = composite_token.split(".", 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None
    return parts[0], parts[1]


def _get_fernet() -> Fernet:
    settings = get_settings()
    digest = hashlib.sha256(settings.mfa_encryption_key.encode("utf-8")).digest()
    fernet_key = base64.urlsafe_b64encode(digest)
    return Fernet(fernet_key)


def encrypt_mfa_secret(totp_secret: str) -> str:
    """Encrypt a TOTP base32 secret at rest using Fernet (AES-128-CBC + HMAC-SHA256)."""
    return _get_fernet().encrypt(totp_secret.encode("utf-8")).decode("utf-8")


def decrypt_mfa_secret(encrypted_secret: str) -> str:
    """Decrypt an encrypted TOTP secret."""
    return _get_fernet().decrypt(encrypted_secret.encode("utf-8")).decode("utf-8")


def generate_csrf_token(session_id: str) -> str:
    """Create an HMAC-SHA256 bound CSRF token for cookie-authenticated sessions."""
    settings = get_settings()
    nonce = secrets.token_urlsafe(16)
    mac = hmac.new(
        settings.csrf_secret_key.encode("utf-8"),
        f"{session_id}:{nonce}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return f"{nonce}.{mac}"


def verify_csrf_token(session_id: str, csrf_header: str | None, csrf_cookie: str | None) -> bool:
    """Validate double-submit + session-bound HMAC CSRF token in constant time."""
    if not csrf_header or not csrf_cookie:
        return False
    if not hmac.compare_digest(csrf_header, csrf_cookie):
        return False
    if "." not in csrf_header:
        return False
    nonce, provided_mac = csrf_header.split(".", 1)
    settings = get_settings()
    expected_mac = hmac.new(
        settings.csrf_secret_key.encode("utf-8"),
        f"{session_id}:{nonce}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(provided_mac, expected_mac)
