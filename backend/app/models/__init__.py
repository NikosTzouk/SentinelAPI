"""Aggregate model imports for SQLAlchemy metadata registration and Alembic."""
from __future__ import annotations

from app.models.demohealth import Appointment, PatientRecord
from app.models.enums import (
    FindingStatus,
    SecurityEventType,
    SecurityTestCategory,
    SeverityLevel,
    TestExecutionStatus,
    UserRole,
)
from app.models.monitoring import RuntimeConfig, SecurityEvent, SecurityReportRecord
from app.models.testing import SecurityTestResult, SecurityTestRun
from app.models.user import LoginAttempt, PasswordResetToken, RefreshTokenSession, User
from app.models.vulnerability import (
    RemediationTask,
    RemediationVerificationLog,
    VulnerabilityFinding,
)

__all__ = [
    "Appointment",
    "FindingStatus",
    "LoginAttempt",
    "PasswordResetToken",
    "PatientRecord",
    "RefreshTokenSession",
    "RemediationTask",
    "RemediationVerificationLog",
    "RuntimeConfig",
    "SecurityEvent",
    "SecurityEventType",
    "SecurityReportRecord",
    "SecurityTestCategory",
    "SecurityTestResult",
    "SecurityTestRun",
    "SeverityLevel",
    "TestExecutionStatus",
    "User",
    "UserRole",
    "VulnerabilityFinding",
]
