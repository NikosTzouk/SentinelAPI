"""Domain enumerations for SentinelAPI."""
from __future__ import annotations

from enum import Enum


class UserRole(str, Enum):
    ADMINISTRATOR = "Administrator"
    SECURITY_ANALYST = "Security Analyst"
    DEVELOPER = "Developer"
    VIEWER = "Viewer"


class SeverityLevel(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class FindingStatus(str, Enum):
    OPEN = "Open"
    IN_PROGRESS = "In Progress"
    FIXED = "Fixed"
    VERIFIED = "Verified"
    REOPENED = "Reopened"
    ACCEPTED_RISK = "Accepted Risk"


class TestExecutionStatus(str, Enum):
    PASS = "PASS"  # nosec B105
    FAIL = "FAIL"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


class SecurityTestCategory(str, Enum):
    AUTHENTICATION = "Authentication"
    AUTHORIZATION = "Authorization"
    INPUT_VALIDATION = "Input Validation"
    CONFIGURATION = "API Configuration"
    BUSINESS_LOGIC = "Business Logic"


class SecurityEventType(str, Enum):
    AUTH_LOGIN_SUCCESS = "AUTH_LOGIN_SUCCESS"
    AUTH_LOGIN_FAILURE = "AUTH_LOGIN_FAILURE"
    AUTH_LOGOUT = "AUTH_LOGOUT"
    AUTH_INVALID_TOKEN = "AUTH_INVALID_TOKEN"  # nosec B105
    AUTH_TOKEN_REUSE_DETECTED = "AUTH_TOKEN_REUSE_DETECTED"  # nosec B105
    ACCOUNT_LOCKOUT = "ACCOUNT_LOCKOUT"
    MFA_ENROLLED = "MFA_ENROLLED"
    MFA_FAILURE = "MFA_FAILURE"
    AUTHZ_VIOLATION = "AUTHZ_VIOLATION"
    RATE_LIMIT_EXCEEDED = "RATE_LIMIT_EXCEEDED"
    SUSPICIOUS_REQUEST = "SUSPICIOUS_REQUEST"
    ADMIN_ACTION = "ADMIN_ACTION"
    SECURITY_SCAN_EXECUTED = "SECURITY_SCAN_EXECUTED"
    REMEDIATION_VERIFIED = "REMEDIATION_VERIFIED"
    DETECTION_ALERT = "DETECTION_ALERT"
