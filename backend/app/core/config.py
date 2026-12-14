"""Application configuration and security environment validation."""
from __future__ import annotations

import json
import secrets
from functools import lru_cache
from typing import Any

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_JWT_DEFAULT = "sentinel_local_dev_jwt_secret_key_not_for_production_use_48b"
_DEV_CSRF_DEFAULT = "sentinel_local_dev_csrf_secret_key_not_for_production_use_48b"
_DEV_MFA_DEFAULT = "sentinel_local_dev_mfa_secret_32b_key_012345"


class Settings(BaseSettings):
    """Typed environment-backed application configuration."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "SentinelAPI"
    app_env: str = "development"  # development | testing | staging | production
    app_version: str = "1.0.0"
    api_v1_prefix: str = "/api/v1"
    debug: bool = False

    # Cryptographic keys
    jwt_secret_key: str = _DEV_JWT_DEFAULT
    csrf_secret_key: str = _DEV_CSRF_DEFAULT
    mfa_encryption_key: str = _DEV_MFA_DEFAULT

    # Token & Cookie settings
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    mfa_challenge_expire_minutes: int = 5
    password_reset_expire_minutes: int = 30
    cookie_secure: bool = False
    cookie_samesite: str = "lax"
    refresh_cookie_name: str = "sentinel_rt"
    csrf_cookie_name: str = "sentinel_csrf"

    # Persistence & Cache
    database_url: str = "sqlite:///./sentinelapi.db"
    redis_url: str = "redis://localhost:6379/0"
    redis_fallback_enabled: bool = True

    # HTTP & Request Safety
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8080",
        "http://127.0.0.1:8080",
    ]
    max_request_body_bytes: int = 262_144  # 256 KB strict API payload cap

    # Rate Limiting & Brute-Force Protection Defaults
    rate_limit_enabled: bool = True
    rate_limit_default_per_minute: int = 120
    rate_limit_user_per_minute: int = 180
    rate_limit_auth_per_minute: int = 10
    max_failed_login_attempts: int = 5
    account_lockout_minutes: int = 15

    # API Security Testing Engine Scope
    self_target_base_url: str = "http://127.0.0.1:8000"
    allowed_test_targets: list[str] = [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://backend:8000",
        "http://testserver",
    ]
    allow_external_targets: bool = False
    scanner_request_timeout_seconds: float = 8.0

    # Isolated Vulnerable Training Fixtures (Disabled by default; blocked in production)
    enable_training_fixtures: bool = False

    # Optional OWASP ZAP Daemon Integration
    zap_api_url: str = "http://localhost:8090"
    zap_api_key: str = ""

    # Demo Seeding
    seed_demo_data: bool = True

    @field_validator("cors_origins", "allowed_test_targets", mode="before")
    @classmethod
    def _parse_string_list(cls, value: Any) -> list[str]:
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return []
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                return [str(item).strip() for item in parsed if str(item).strip()]
            return [part.strip() for part in stripped.split(",") if part.strip()]
        return []

    @model_validator(mode="after")
    def _validate_production_security(self) -> Settings:
        env = self.app_env.lower().strip()
        if env == "production":
            insecure_markers = ("change_me", "sentinel_dev_", "sentinel_local_dev_")
            for field_name, secret_val in (
                ("JWT_SECRET_KEY", self.jwt_secret_key),
                ("CSRF_SECRET_KEY", self.csrf_secret_key),
                ("MFA_ENCRYPTION_KEY", self.mfa_encryption_key),
            ):
                lower_val = secret_val.lower()
                if len(secret_val) < 32 or any(marker in lower_val for marker in insecure_markers):
                    raise ValueError(
                        f"{field_name} must be a strong 32+ character CSPRNG secret in production."
                    )
            if self.enable_training_fixtures:
                raise ValueError(
                    "ENABLE_TRAINING_FIXTURES cannot be enabled when APP_ENV=production."
                )
            if self.debug:
                raise ValueError("DEBUG cannot be enabled when APP_ENV=production.")
            if "*" in self.cors_origins:
                raise ValueError("Wildcard CORS origin ('*') is prohibited in production.")
            self.cookie_secure = True
        return self

    @property
    def is_production(self) -> bool:
        return self.app_env.lower().strip() == "production"

    @property
    def docs_enabled(self) -> bool:
        return not self.is_production


def generate_ephemeral_token(nbytes: int = 32) -> str:
    """Generate a URL-safe cryptographically secure token."""
    return secrets.token_urlsafe(nbytes)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
