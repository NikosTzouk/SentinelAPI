"""JWT creation, strict claim & signature verification, and Redis JTI revocation."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from jwt import InvalidTokenError

from app.core.config import get_settings
from app.core.redis_client import redis_manager

JWT_ISSUER = "SentinelAPI"
JWT_ACCESS_AUDIENCE = "sentinelapi-api"
JWT_MFA_AUDIENCE = "sentinelapi-mfa"


class TokenValidationError(Exception):
    """Raised when a JWT fails signature, claim, expiration, or revocation checks."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def create_access_token(
    user_id: str,
    role: str,
    session_id: str | None = None,
    expires_delta: timedelta | None = None,
) -> tuple[str, str, datetime]:
    """Mint a signed short-lived access JWT and return `(encoded_jwt, jti, expires_at)`."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.access_token_expire_minutes)
    )
    jti = str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": user_id,
        "role": role,
        "jti": jti,
        "typ": "access",
        "iss": JWT_ISSUER,
        "aud": JWT_ACCESS_AUDIENCE,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    if session_id:
        payload["sid"] = session_id

    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return encoded, jti, expire


def create_mfa_challenge_token(user_id: str) -> str:
    """Mint a short-lived single-purpose JWT used exclusively to complete TOTP MFA verification."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=settings.mfa_challenge_expire_minutes)
    payload: dict[str, Any] = {
        "sub": user_id,
        "jti": str(uuid.uuid4()),
        "typ": "mfa_challenge",
        "iss": JWT_ISSUER,
        "aud": JWT_MFA_AUDIENCE,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def revoke_token_jti(jti: str, exp_timestamp: int) -> None:
    """Record a JWT `jti` in Redis until its natural expiration timestamp."""
    now_ts = int(datetime.now(timezone.utc).timestamp())
    ttl = max(1, exp_timestamp - now_ts)
    redis_manager.set_with_ttl(f"revoked_jti:{jti}", "1", ttl)


def is_jti_revoked(jti: str) -> bool:
    return redis_manager.get(f"revoked_jti:{jti}") is not None


def decode_and_validate_token(token: str, expected_type: str = "access") -> dict[str, Any]:
    """Strictly verify JWT algorithm, signature, claims, audience, issuer, and JTI blocklist."""
    settings = get_settings()
    expected_audience = JWT_ACCESS_AUDIENCE if expected_type == "access" else JWT_MFA_AUDIENCE

    try:
        header = jwt.get_unverified_header(token)
    except InvalidTokenError as exc:
        raise TokenValidationError("malformed_header") from exc

    alg = header.get("alg")
    if alg != settings.jwt_algorithm:
        raise TokenValidationError("disallowed_algorithm")

    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            audience=expected_audience,
            issuer=JWT_ISSUER,
            options={
                "require": ["exp", "iat", "nbf", "sub", "jti", "iss", "aud", "typ"],
            },
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenValidationError("token_expired") from exc
    except jwt.InvalidSignatureError as exc:
        raise TokenValidationError("invalid_signature") from exc
    except InvalidTokenError as exc:
        raise TokenValidationError("invalid_claims") from exc

    if payload.get("typ") != expected_type:
        raise TokenValidationError("unexpected_token_type")

    jti = str(payload.get("jti", ""))
    if not jti or is_jti_revoked(jti):
        raise TokenValidationError("token_revoked")

    return payload
