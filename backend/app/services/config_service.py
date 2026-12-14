"""Runtime security configuration service backed by PostgreSQL/SQLite."""
from __future__ import annotations

import json

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.monitoring import RuntimeConfig
from app.schemas.api_schemas import RuntimeSecuritySettingsPayload

RUNTIME_SECURITY_KEY = "security_settings"


def get_runtime_security_settings(db: Session) -> RuntimeSecuritySettingsPayload:
    """Load effective security settings (DB override or environment defaults)."""
    settings = get_settings()
    defaults = RuntimeSecuritySettingsPayload(
        rate_limit_enabled=settings.rate_limit_enabled,
        rate_limit_default_per_minute=settings.rate_limit_default_per_minute,
        rate_limit_user_per_minute=settings.rate_limit_user_per_minute,
        rate_limit_auth_per_minute=settings.rate_limit_auth_per_minute,
        max_failed_login_attempts=settings.max_failed_login_attempts,
        account_lockout_minutes=settings.account_lockout_minutes,
        enable_training_fixtures=False if settings.is_production else settings.enable_training_fixtures,
        training_bola_patched=False,
        scanner_request_timeout_seconds=settings.scanner_request_timeout_seconds,
    )

    record = db.get(RuntimeConfig, RUNTIME_SECURITY_KEY)
    if record is None:
        return defaults

    try:
        stored = json.loads(record.value_json)
        merged = defaults.model_dump()
        merged.update(stored)
        if settings.is_production:
            merged["enable_training_fixtures"] = False
        return RuntimeSecuritySettingsPayload(**merged)
    except (ValueError, TypeError):
        return defaults


def update_runtime_security_settings(
    db: Session,
    payload: RuntimeSecuritySettingsPayload,
    updated_by_user_id: str,
) -> RuntimeSecuritySettingsPayload:
    """Persist updated runtime security settings with production safety guardrails."""
    settings = get_settings()
    if settings.is_production and payload.enable_training_fixtures:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vulnerable training fixtures are strictly disabled in production.",
        )

    record = db.get(RuntimeConfig, RUNTIME_SECURITY_KEY)
    serialized = json.dumps(payload.model_dump())
    if record is None:
        record = RuntimeConfig(
            key=RUNTIME_SECURITY_KEY,
            value_json=serialized,
            updated_by_user_id=updated_by_user_id,
        )
        db.add(record)
    else:
        record.value_json = serialized
        record.updated_by_user_id = updated_by_user_id

    db.commit()
    return payload
