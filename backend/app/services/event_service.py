"""Security Event Monitoring & Real-Time Suspicious Activity Detection Engine (Module E)."""
from __future__ import annotations

import json
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.redis_client import redis_manager
from app.models.enums import SecurityEventType, SeverityLevel
from app.models.monitoring import SecurityEvent
from app.utils.sanitizer import sanitize_metadata

# Built-in detection rules registry exposed to API & Dashboard
DETECTION_RULES: list[dict[str, Any]] = [
    {
        "rule_id": "DET-AUTH-001",
        "name": "Brute-Force / Repeated Failed Logins",
        "trigger_event": SecurityEventType.AUTH_LOGIN_FAILURE.value,
        "threshold": 4,
        "window_seconds": 300,
        "alert_severity": SeverityLevel.HIGH.value,
        "description": "Triggers when 4 or more failed authentication attempts originate from the same IP within 5 minutes.",
    },
    {
        "rule_id": "DET-AUTHZ-002",
        "name": "Repeated Unauthorized Resource / Privilege Access",
        "trigger_event": SecurityEventType.AUTHZ_VIOLATION.value,
        "threshold": 3,
        "window_seconds": 300,
        "alert_severity": SeverityLevel.HIGH.value,
        "description": "Triggers when 3 or more BOLA/BFLA authorization denials occur for the same actor within 5 minutes.",
    },
    {
        "rule_id": "DET-JWT-003",
        "name": "Repeated Invalid or Tampered JWT Submissions",
        "trigger_event": SecurityEventType.AUTH_INVALID_TOKEN.value,
        "threshold": 4,
        "window_seconds": 300,
        "alert_severity": SeverityLevel.MEDIUM.value,
        "description": "Triggers when 4 or more malformed, expired, or forged JWTs are submitted from the same IP within 5 minutes.",
    },
    {
        "rule_id": "DET-RATE-004",
        "name": "Sustained Rate-Limit Abuse / Request Flood",
        "trigger_event": SecurityEventType.RATE_LIMIT_EXCEEDED.value,
        "threshold": 3,
        "window_seconds": 300,
        "alert_severity": SeverityLevel.MEDIUM.value,
        "description": "Triggers when a client violates API rate-limit thresholds 3 or more times within 5 minutes.",
    },
    {
        "rule_id": "DET-TOKEN-005",
        "name": "Revoked Refresh Token Reuse (Session Hijack Indicator)",
        "trigger_event": SecurityEventType.AUTH_TOKEN_REUSE_DETECTED.value,
        "threshold": 1,
        "window_seconds": 300,
        "alert_severity": SeverityLevel.CRITICAL.value,
        "description": "Triggers immediately when a rotated or revoked refresh token is replayed, revoking the entire token family.",
    },
]


def record_security_event(
    db: Session,
    *,
    event_type: SecurityEventType | str,
    severity: SeverityLevel | str,
    endpoint: str,
    http_method: str = "GET",
    description: str,
    source_ip: str | None = None,
    user_id: str | None = None,
    detection_rule_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    commit: bool = True,
) -> SecurityEvent:
    """Persist a sanitized security event and evaluate real-time correlation rules."""
    ev_type_str = event_type.value if isinstance(event_type, SecurityEventType) else str(event_type)
    sev_str = severity.value if isinstance(severity, SeverityLevel) else str(severity)
    safe_meta = sanitize_metadata(metadata)

    event = SecurityEvent(
        event_type=ev_type_str,
        severity=sev_str,
        source_ip=source_ip,
        user_id=user_id,
        endpoint=endpoint[:255],
        http_method=http_method[:16].upper(),
        description=description,
        detection_rule_id=detection_rule_id,
        metadata_json=json.dumps(safe_meta),
    )
    db.add(event)
    if commit:
        db.commit()
        db.refresh(event)

    # Evaluate correlation rules for primary events (avoid recursive evaluation on DETECTION_ALERT)
    if ev_type_str != SecurityEventType.DETECTION_ALERT.value:
        _evaluate_detection_rules(
            db,
            event_type=ev_type_str,
            source_ip=source_ip,
            user_id=user_id,
            endpoint=endpoint,
            http_method=http_method,
            commit=commit,
        )

    return event


def _evaluate_detection_rules(
    db: Session,
    *,
    event_type: str,
    source_ip: str | None,
    user_id: str | None,
    endpoint: str,
    http_method: str,
    commit: bool,
) -> None:
    actor_key = user_id or source_ip or "unknown"
    for rule in DETECTION_RULES:
        if rule["trigger_event"] != event_type:
            continue

        rule_id = str(rule["rule_id"])
        window = int(rule["window_seconds"])
        threshold = int(rule["threshold"])

        count, _ttl = redis_manager.increment_counter(
            f"det_counter:{rule_id}:{actor_key}", window
        )
        if count >= threshold:
            cooldown_key = f"det_alerted:{rule_id}:{actor_key}"
            if redis_manager.get(cooldown_key) is None:
                redis_manager.set_with_ttl(cooldown_key, "1", 120)
                alert = SecurityEvent(
                    event_type=SecurityEventType.DETECTION_ALERT.value,
                    severity=str(rule["alert_severity"]),
                    source_ip=source_ip,
                    user_id=user_id,
                    endpoint=endpoint[:255],
                    http_method=http_method[:16].upper(),
                    description=(
                        f"[{rule_id}] {rule['name']}: observed {count} "
                        f"'{event_type}' events from actor '{actor_key}' within {window}s."
                    ),
                    detection_rule_id=rule_id,
                    metadata_json=json.dumps(
                        {
                            "rule_id": rule_id,
                            "rule_name": rule["name"],
                            "observed_count": count,
                            "threshold": threshold,
                            "actor": actor_key,
                            "trigger_event": event_type,
                        }
                    ),
                )
                db.add(alert)
                if commit:
                    db.commit()


def get_event_aggregations(db: Session) -> dict[str, Any]:
    """Return severity and event_type distribution counts for the monitoring dashboard."""
    sev_rows = db.execute(
        select(SecurityEvent.severity, func.count(SecurityEvent.id)).group_by(SecurityEvent.severity)
    ).all()
    type_rows = db.execute(
        select(SecurityEvent.event_type, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.event_type)
        .order_by(func.count(SecurityEvent.id).desc())
    ).all()
    alert_count = (
        db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.event_type == SecurityEventType.DETECTION_ALERT.value
            )
        )
        or 0
    )
    total_count = db.scalar(select(func.count(SecurityEvent.id))) or 0

    return {
        "total_events": int(total_count),
        "active_alerts": int(alert_count),
        "by_severity": {str(sev): int(cnt) for sev, cnt in sev_rows},
        "by_type": {str(ev_t): int(cnt) for ev_t, cnt in type_rows},
        "detection_rules": DETECTION_RULES,
    }
