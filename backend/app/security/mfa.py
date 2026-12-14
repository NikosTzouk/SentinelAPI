"""TOTP multi-factor authentication utilities with anti-replay enforcement."""
from __future__ import annotations

import pyotp

from app.core.redis_client import redis_manager


def generate_totp_secret() -> str:
    """Generate a CSPRNG 160-bit Base32 TOTP secret."""
    return pyotp.random_base32(length=32)


def build_provisioning_uri(secret: str, email: str) -> str:
    """Construct an `otpauth://` URI compatible with standard authenticator apps."""
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=email, issuer_name="SentinelAPI")


def current_totp_code(secret: str) -> str:
    """Return the active TOTP code (used exclusively in automated test suites)."""
    return pyotp.TOTP(secret).now()


def verify_totp_code(user_id: str, secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code and block replay within the validity window."""
    normalized = (code or "").strip().replace(" ", "")
    if not normalized.isdigit() or len(normalized) != 6:
        return False

    replay_key = f"totp_replay:{user_id}:{normalized}"
    if redis_manager.get(replay_key) is not None:
        return False

    totp = pyotp.TOTP(secret)
    if not totp.verify(normalized, valid_window=1):
        return False

    # Prevent same OTP from being accepted a second time within 90 seconds
    redis_manager.set_with_ttl(replay_key, "1", 90)
    return True
