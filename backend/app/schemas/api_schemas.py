"""Pydantic v2 request and response schemas with strict input validation and mass-assignment guards."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.enums import (
    FindingStatus,
    SecurityTestCategory,
    SeverityLevel,
    UserRole,
)

PASSWORD_UPPER_RE = re.compile(r"[A-Z]")
PASSWORD_LOWER_RE = re.compile(r"[a-z]")
PASSWORD_DIGIT_RE = re.compile(r"[0-9]")
PASSWORD_SYMBOL_RE = re.compile(r"[^A-Za-z0-9]")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


def validate_strong_password(password: str) -> str:
    if len(password) < 12 or len(password) > 128:
        raise ValueError("Password must be between 12 and 128 characters.")
    if not PASSWORD_UPPER_RE.search(password):
        raise ValueError("Password must include at least one uppercase letter.")
    if not PASSWORD_LOWER_RE.search(password):
        raise ValueError("Password must include at least one lowercase letter.")
    if not PASSWORD_DIGIT_RE.search(password):
        raise ValueError("Password must include at least one digit.")
    if not PASSWORD_SYMBOL_RE.search(password):
        raise ValueError("Password must include at least one special character.")
    return password


# ---------------------------------------------------------------------------
# Authentication & Identity Schemas (Mass-Assignment Hardened: extra="forbid")
# ---------------------------------------------------------------------------


class UserRegisterRequest(BaseModel):
    """Public self-registration schema. Note: `role` is intentionally omitted to prevent mass-assignment privilege escalation."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    username: str = Field(min_length=3, max_length=32)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("username")
    @classmethod
    def _validate_username(cls, v: str) -> str:
        if not USERNAME_RE.match(v):
            raise ValueError("Username may only contain letters, digits, '_', '.', or '-'.")
        return v

    @field_validator("password")
    @classmethod
    def _validate_password(cls, v: str) -> str:
        return validate_strong_password(v)


class UserLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier: str = Field(min_length=2, max_length=255, description="Email or username")
    password: str = Field(min_length=1, max_length=128)
    totp_code: str | None = Field(default=None, max_length=12)


class MFAChallengeVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mfa_challenge_token: str = Field(min_length=16, max_length=2048)
    totp_code: str = Field(min_length=6, max_length=8)


class RefreshTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    refresh_token: str | None = Field(default=None, max_length=512)


class LogoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    refresh_token: str | None = Field(default=None, max_length=512)
    revoke_all_sessions: bool = False


class PasswordResetRequestInit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr


class PasswordResetConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reset_token: str = Field(min_length=16, max_length=512)
    new_password: str = Field(min_length=12, max_length=128)

    @field_validator("new_password")
    @classmethod
    def _validate_new_pw(cls, v: str) -> str:
        return validate_strong_password(v)


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)

    @field_validator("new_password")
    @classmethod
    def _validate_new_pw(cls, v: str) -> str:
        return validate_strong_password(v)


class MFAEnrollVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    totp_code: str = Field(min_length=6, max_length=8)


class MFADisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=128)
    totp_code: str = Field(min_length=6, max_length=8)


class UserProfileUpdateRequest(BaseModel):
    """Profile update strictly forbids modifying `role`, `is_active`, or `mfa_enabled`."""

    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(min_length=2, max_length=120)


class AdminUserRoleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: UserRole
    is_active: bool = True


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    username: str
    full_name: str
    role: str
    is_active: bool
    mfa_enabled: bool
    last_login_at: datetime | None = None
    created_at: datetime


class AuthTokenResponse(BaseModel):
    access_token: str | None = None
    refresh_token: str | None = None
    csrf_token: str | None = None
    token_type: str = "bearer"
    expires_in: int | None = None
    mfa_required: bool = False
    mfa_challenge_token: str | None = None
    user: UserResponse | None = None


class SessionInfoResponse(BaseModel):
    id: str
    token_family_id: str
    ip_address: str | None
    user_agent: str | None
    is_revoked: bool
    created_at: datetime
    last_used_at: datetime | None
    expires_at: datetime


# ---------------------------------------------------------------------------
# DemoHealth API Schemas
# ---------------------------------------------------------------------------


class PatientCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(min_length=2, max_length=120)
    date_of_birth: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    blood_type: str = Field(pattern=r"^(A|B|AB|O)[+-]$")
    allergies_summary: str = Field(default="None reported", max_length=240)
    clinical_notes: str = Field(default="", max_length=2000)


class PatientUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allergies_summary: str | None = Field(default=None, max_length=240)
    clinical_notes: str | None = Field(default=None, max_length=2000)


class PatientResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    medical_record_number: str
    owner_user_id: str
    assigned_clinician_id: str | None
    full_name: str
    date_of_birth: str
    blood_type: str
    allergies_summary: str
    clinical_notes: str
    is_synthetic: bool
    created_at: datetime
    updated_at: datetime


class AppointmentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    patient_id: str = Field(min_length=8, max_length=36)
    department: str = Field(min_length=2, max_length=96)
    scheduled_for: datetime
    reason: str = Field(min_length=3, max_length=240)


class AppointmentStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str = Field(pattern=r"^(SCHEDULED|CONFIRMED|COMPLETED|CANCELLED)$")


class AppointmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    patient_id: str
    owner_user_id: str
    department: str
    scheduled_for: datetime
    status: str
    reason: str
    created_at: datetime


# ---------------------------------------------------------------------------
# Security Testing Engine Schemas
# ---------------------------------------------------------------------------


class RunTestsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    categories: list[SecurityTestCategory] | None = None
    test_ids: list[str] | None = None
    target_base_url: str | None = Field(default=None, max_length=255)
    external_scope_authorized: bool = False
    include_training_fixture_tests: bool = False


class TestCaseDescriptor(BaseModel):
    test_id: str
    category: str
    title: str
    description: str
    target_endpoint: str
    http_method: str
    methodology: str
    severity: str
    owasp_category: str
    cwe_id: str
    remediation_guidance: str
    targets_training_fixture: bool = False
    last_status: str | None = None
    last_executed_at: datetime | None = None


class TestResultResponse(BaseModel):
    id: str
    test_id: str
    category: str
    title: str
    target_endpoint: str
    http_method: str
    status: str
    severity: str
    duration_ms: int
    evidence: dict[str, Any]
    remediation_guidance: str
    executed_at: datetime


class TestRunResponse(BaseModel):
    id: str
    target_base_url: str
    total_tests: int
    passed_tests: int
    failed_tests: int
    error_tests: int
    skipped_tests: int
    findings_generated: int
    duration_ms: int
    started_at: datetime
    completed_at: datetime | None
    results: list[TestResultResponse] = []


# ---------------------------------------------------------------------------
# Vulnerability Management & Remediation Verification Schemas
# ---------------------------------------------------------------------------


class FindingCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=5, max_length=220)
    description: str = Field(min_length=10, max_length=4000)
    category: str = Field(min_length=3, max_length=64)
    affected_endpoint: str = Field(min_length=1, max_length=255)
    http_method: str = Field(min_length=3, max_length=12)
    severity: SeverityLevel
    cvss_vector: str | None = Field(default=None, max_length=128)
    cwe_id: str | None = Field(default=None, max_length=32)
    owasp_category: str = Field(min_length=4, max_length=128)
    technical_evidence: str = Field(min_length=3, max_length=6000)
    reproduction_steps: str = Field(min_length=3, max_length=4000)
    business_impact: str = Field(min_length=3, max_length=4000)
    remediation_recommendation: str = Field(min_length=3, max_length=4000)
    source_test_id: str | None = Field(default=None, max_length=48)


class FindingUpdateRequest(BaseModel):
    """Manual update schema. Note: `Verified` cannot be set manually — requires automated retest."""

    model_config = ConfigDict(extra="forbid")

    status: FindingStatus | None = None
    assigned_to_user_id: str | None = Field(default=None, max_length=36)
    notes: str | None = Field(default=None, max_length=2000)


class RemediationTaskCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(min_length=8, max_length=36)
    title: str = Field(min_length=4, max_length=220)
    assignee_user_id: str | None = Field(default=None, max_length=36)
    notes: str = Field(default="", max_length=2000)
    due_date: datetime | None = None


class RemediationTaskUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str = Field(pattern=r"^(Pending|In Progress|Ready for Retest|Verified|Failed Retest)$")
    notes: str | None = Field(default=None, max_length=2000)
    assignee_user_id: str | None = Field(default=None, max_length=36)


class RetestFindingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    notes: str | None = Field(default=None, max_length=1000)


# ---------------------------------------------------------------------------
# Runtime Settings & Reporting Schemas
# ---------------------------------------------------------------------------


class RuntimeSecuritySettingsPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rate_limit_enabled: bool = True
    rate_limit_default_per_minute: int = Field(ge=10, le=5000, default=120)
    rate_limit_user_per_minute: int = Field(ge=10, le=5000, default=180)
    rate_limit_auth_per_minute: int = Field(ge=3, le=200, default=10)
    max_failed_login_attempts: int = Field(ge=3, le=25, default=5)
    account_lockout_minutes: int = Field(ge=1, le=120, default=15)
    enable_training_fixtures: bool = False
    training_bola_patched: bool = False
    scanner_request_timeout_seconds: float = Field(ge=1.0, le=30.0, default=8.0)


class GenerateReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(default="SentinelAPI Security Posture & Verification Report", max_length=200)
    include_informational: bool = True
