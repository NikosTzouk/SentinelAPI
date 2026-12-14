"""Metadata sanitization (zero-secret logging) and official FIRST.org CVSS v3.1 Base Score calculator."""
from __future__ import annotations

import math
from typing import Any

SENSITIVE_KEYS = {
    "password",
    "new_password",
    "current_password",
    "password_hash",
    "token",
    "access_token",
    "refresh_token",
    "mfa_token",
    "reset_token",
    "secret",
    "mfa_secret",
    "mfa_secret_encrypted",
    "totp_code",
    "otp",
    "code",
    "authorization",
    "cookie",
    "set-cookie",
    "x-csrf-token",
    "csrf_token",
    "api_key",
    "x-api-key",
}


def sanitize_metadata(data: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively redact sensitive authentication/session keys before logging or persisting."""
    if not data:
        return {}
    cleaned: dict[str, Any] = {}
    for key, value in data.items():
        lower_key = str(key).lower().strip()
        if lower_key in SENSITIVE_KEYS or any(
            marker in lower_key for marker in ("password", "secret", "token", "cookie", "apikey")
        ):
            cleaned[str(key)] = "[REDACTED]"
        elif isinstance(value, dict):
            cleaned[str(key)] = sanitize_metadata(value)
        elif isinstance(value, list):
            cleaned[str(key)] = [
                sanitize_metadata(item) if isinstance(item, dict) else str(item)[:256]
                for item in value[:25]
            ]
        elif value is None or isinstance(value, int | float | bool):
            cleaned[str(key)] = value
        else:
            text = str(value)
            if text.lower().startswith("bearer "):
                cleaned[str(key)] = "Bearer [REDACTED]"
            else:
                cleaned[str(key)] = text[:500]
    return cleaned


def sanitize_headers(headers: dict[str, str] | Any) -> dict[str, str]:
    """Return HTTP headers safe for persistence in security evidence."""
    raw = dict(headers) if headers is not None else {}
    safe: dict[str, str] = {}
    for k, v in raw.items():
        lk = k.lower()
        if lk in {"authorization", "cookie", "set-cookie", "x-csrf-token", "x-api-key"}:
            safe[k] = "[REDACTED]"
        else:
            safe[k] = str(v)[:300]
    return safe


def _cvss_roundup(value: float) -> float:
    """Official CVSS v3.1 Roundup function (smallest 1-decimal number >= value)."""
    int_input = round(value * 100_000)
    if (int_input % 10_000) == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def calculate_cvss_v31_base_score(vector: str) -> float:
    """Calculate the exact CVSS v3.1 Base Score according to the FIRST.org v3.1 specification.

    Raises ValueError if the vector string is malformed.
    Example: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N' -> 8.1
    """
    if not vector or not vector.startswith("CVSS:3.1/"):
        raise ValueError("CVSS vector must begin with 'CVSS:3.1/'.")

    parts = vector.split("/")[1:]
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            raise ValueError(f"Malformed CVSS metric segment: {part}")
        k, v = part.split(":", 1)
        metrics[k] = v

    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if not required.issubset(metrics.keys()):
        missing = sorted(required - set(metrics.keys()))
        raise ValueError(f"Missing CVSS v3.1 Base metrics: {', '.join(missing)}")

    av_weights = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_weights = {"L": 0.77, "H": 0.44}
    ui_weights = {"N": 0.85, "R": 0.62}
    cia_weights = {"H": 0.56, "L": 0.22, "N": 0.0}
    scope = metrics["S"]
    if scope not in {"U", "C"}:
        raise ValueError("Invalid Scope (S) metric.")

    pr_weights_unchanged = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_weights_changed = {"N": 0.85, "L": 0.68, "H": 0.50}

    try:
        av = av_weights[metrics["AV"]]
        ac = ac_weights[metrics["AC"]]
        pr = (pr_weights_changed if scope == "C" else pr_weights_unchanged)[metrics["PR"]]
        ui = ui_weights[metrics["UI"]]
        c = cia_weights[metrics["C"]]
        i = cia_weights[metrics["I"]]
        a = cia_weights[metrics["A"]]
    except KeyError as exc:
        raise ValueError(f"Invalid CVSS v3.1 metric value: {exc}") from exc

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        raw_score = min(impact + exploitability, 10.0)
    else:
        raw_score = min(1.08 * (impact + exploitability), 10.0)

    return _cvss_roundup(raw_score)
