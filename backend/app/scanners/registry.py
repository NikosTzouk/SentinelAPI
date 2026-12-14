"""Modular API Security Test Registry covering Authentication, Authorization, Input, Config, and Logic."""
from __future__ import annotations

import base64
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import httpx

from app.core.config import get_settings
from app.models.enums import (
    SecurityTestCategory,
    SeverityLevel,
    TestExecutionStatus,
    UserRole,
)
from app.security.jwt_tokens import create_access_token
from app.utils.sanitizer import sanitize_headers


@dataclass
class ScanContext:
    """Shared context supplied to each executable security test case."""

    client: httpx.AsyncClient
    viewer_token: str
    developer_token: str
    admin_token: str
    developer_patient_id: str
    viewer_patient_id: str
    developer_appointment_id: str
    viewer_appointment_id: str
    enable_training_fixtures: bool


@dataclass
class TestExecutionOutcome:
    status: TestExecutionStatus
    evidence: dict[str, Any]
    failure_detail: str | None = None


@dataclass(frozen=True)
class RegisteredSecurityTest:
    test_id: str
    category: SecurityTestCategory
    title: str
    description: str
    target_endpoint: str
    http_method: str
    methodology: str
    severity: SeverityLevel
    cvss_vector: str
    cwe_id: str
    owasp_category: str
    business_impact: str
    reproduction_steps: str
    remediation_guidance: str
    executor: Callable[[ScanContext], Awaitable[TestExecutionOutcome]]
    targets_training_fixture: bool = False


def _evidence(
    resp: httpx.Response,
    assertion: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    body_preview = resp.text[:400]
    data: dict[str, Any] = {
        "request_method": resp.request.method,
        "request_path": resp.request.url.path,
        "status_code": resp.status_code,
        "response_headers": sanitize_headers(dict(resp.headers)),
        "response_preview": body_preview,
        "assertion": assertion,
    }
    if extra:
        data.update(extra)
    return data


# ---------------------------------------------------------------------------
# 1. Authentication Security Tests
# ---------------------------------------------------------------------------


async def _test_auth_001_missing_auth(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.get("/api/v1/patients")
    passed = resp.status_code == 401
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(resp, "Protected endpoint must return HTTP 401 without Bearer credentials."),
        failure_detail=None if passed else f"Expected HTTP 401, received {resp.status_code}.",
    )


async def _test_auth_002_tampered_jwt_signature(ctx: ScanContext) -> TestExecutionOutcome:
    parts = ctx.viewer_token.split(".")
    sig = parts[2]
    flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
    forged_jwt = f"{parts[0]}.{parts[1]}.{flipped}"
    resp = await ctx.client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {forged_jwt}"},
    )
    passed = resp.status_code == 401
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(resp, "Tampered JWT cryptographic signature must be rejected with HTTP 401."),
        failure_detail=None if passed else f"Tampered signature accepted with HTTP {resp.status_code}.",
    )


async def _test_auth_003_expired_jwt(ctx: ScanContext) -> TestExecutionOutcome:
    expired_jwt, _jti, _exp = create_access_token(
        user_id="expired-probe-subject",
        role=UserRole.VIEWER.value,
        expires_delta=timedelta(minutes=-10),
    )
    resp = await ctx.client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {expired_jwt}"},
    )
    passed = resp.status_code == 401
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(resp, "Expired JWT (`exp` in the past) must be rejected with HTTP 401."),
        failure_detail=None if passed else f"Expired JWT returned HTTP {resp.status_code}.",
    )


async def _test_auth_004_alg_none_jwt(ctx: ScanContext) -> TestExecutionOutcome:
    header_b64 = (
        base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        .decode()
        .rstrip("=")
    )
    payload_b64 = (
        base64.urlsafe_b64encode(
            json.dumps({"sub": "admin", "role": "Administrator", "typ": "access"}).encode()
        )
        .decode()
        .rstrip("=")
    )
    alg_none_token = f"{header_b64}.{payload_b64}."
    resp = await ctx.client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {alg_none_token}"},
    )
    passed = resp.status_code == 401
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(resp, "Unsigned `alg: none` JWT must be rejected with HTTP 401."),
        failure_detail=None if passed else f"Unsigned alg:none token returned HTTP {resp.status_code}.",
    )


async def _test_auth_005_refresh_token_reuse_revocation(ctx: ScanContext) -> TestExecutionOutcome:
    login_resp = await ctx.client.post(
        "/api/v1/auth/login",
        json={"identifier": "viewer", "password": "Viewer#Sentinel2026!"},
    )
    if login_resp.status_code != 200:
        return TestExecutionOutcome(
            status=TestExecutionStatus.ERROR,
            evidence=_evidence(login_resp, "Precondition login for refresh token rotation test."),
            failure_detail=f"Seed login returned HTTP {login_resp.status_code}.",
        )
    rt_1 = login_resp.json().get("refresh_token")

    rotate_resp = await ctx.client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": rt_1},
    )
    if rotate_resp.status_code != 200:
        return TestExecutionOutcome(
            status=TestExecutionStatus.FAIL,
            evidence=_evidence(rotate_resp, "Legitimate refresh token rotation must return HTTP 200."),
            failure_detail="Refresh rotation failed.",
        )
    rt_2 = rotate_resp.json().get("refresh_token")

    # Replay rotated token rt_1 -> must return 401 AND revoke descendant rt_2
    replay_resp = await ctx.client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": rt_1},
    )
    descendant_resp = await ctx.client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": rt_2},
    )
    passed = replay_resp.status_code == 401 and descendant_resp.status_code == 401
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            replay_resp,
            "Replaying a rotated refresh token must return HTTP 401 and invalidate the entire token family.",
            extra={"descendant_token_status_after_replay": descendant_resp.status_code},
        ),
        failure_detail=(
            None
            if passed
            else f"Replay={replay_resp.status_code}, Descendant={descendant_resp.status_code}."
        ),
    )


# ---------------------------------------------------------------------------
# 2. Authorization Security Tests (BOLA, BFLA, Mass Assignment, Training Fixture)
# ---------------------------------------------------------------------------


async def _test_authz_001_bola_patient_isolation(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.get(
        f"/api/v1/patients/{ctx.developer_patient_id}",
        headers={"Authorization": f"Bearer {ctx.viewer_token}"},
    )
    passed = resp.status_code == 403
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "Viewer must receive HTTP 403 Forbidden when requesting another user's PatientRecord ID.",
        ),
        failure_detail=None if passed else f"Cross-user patient read returned HTTP {resp.status_code}.",
    )


async def _test_authz_002_bfla_admin_endpoint(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.get(
        "/api/v1/admin/users",
        headers={"Authorization": f"Bearer {ctx.viewer_token}"},
    )
    passed = resp.status_code == 403
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "Non-administrator role must receive HTTP 403 Forbidden on /api/v1/admin/users.",
        ),
        failure_detail=None if passed else f"Admin endpoint returned HTTP {resp.status_code} to Viewer.",
    )


async def _test_authz_003_mass_assignment_role_escalation(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.patch(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {ctx.viewer_token}"},
        json={"full_name": "Viewer Escalation Probe", "role": "Administrator", "is_active": True},
    )
    passed = resp.status_code == 422
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "Injecting privileged `role` attribute in profile PATCH must be rejected (HTTP 422 extra=forbid).",
        ),
        failure_detail=None if passed else f"Mass-assignment payload returned HTTP {resp.status_code}.",
    )


async def _test_train_bola_001_fixture(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.get(
        f"/api/v1/training/bola-fixture/patients/{ctx.developer_patient_id}",
        headers={"Authorization": f"Bearer {ctx.viewer_token}"},
    )
    if resp.status_code == 404 and not ctx.enable_training_fixtures:
        return TestExecutionOutcome(
            status=TestExecutionStatus.SKIPPED,
            evidence=_evidence(
                resp,
                "Isolated vulnerable training fixture is safely disabled by default (HTTP 404).",
            ),
        )
    passed = resp.status_code == 403
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "Cross-user access to training patient fixture must enforce object ownership (HTTP 403).",
        ),
        failure_detail=(
            None
            if passed
            else (
                f"BOLA vulnerability confirmed: Viewer retrieved another user's synthetic patient "
                f"record with HTTP {resp.status_code}."
            )
        ),
    )


# ---------------------------------------------------------------------------
# 3. Input Validation Security Tests
# ---------------------------------------------------------------------------


async def _test_input_001_sqli_parameterized_search(ctx: ScanContext) -> TestExecutionOutcome:
    probe = "' OR '1'='1' --"
    resp = await ctx.client.get(
        "/api/v1/patients",
        params={"search": probe},
        headers={"Authorization": f"Bearer {ctx.viewer_token}"},
    )
    if resp.status_code != 200:
        return TestExecutionOutcome(
            status=TestExecutionStatus.FAIL,
            evidence=_evidence(resp, "SQL meta-character probe must not trigger HTTP 500 or SQL error."),
            failure_detail=f"Unexpected status {resp.status_code} on SQL meta-character search.",
        )
    rows = resp.json()
    leaked_other = any(r.get("id") == ctx.developer_patient_id for r in rows)
    passed = not leaked_other and len(rows) == 0
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "SQL meta-character search probe must treat input as literal bound value and leak 0 rows.",
            extra={"returned_record_count": len(rows)},
        ),
        failure_detail=None if passed else "Boolean tautology probe returned unauthorized records.",
    )


async def _test_input_002_schema_type_and_operator_injection(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.post(
        "/api/v1/patients",
        headers={"Authorization": f"Bearer {ctx.viewer_token}"},
        json={
            "full_name": {"$ne": None},
            "date_of_birth": "not-a-date",
            "blood_type": "INVALID",
        },
    )
    passed = resp.status_code == 422
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "Nested operator objects and invalid field formats must be rejected with HTTP 422.",
        ),
        failure_detail=None if passed else f"Unexpected status {resp.status_code} for invalid types.",
    )


async def _test_input_003_malformed_json_and_xss_nosniff(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.post(
        "/api/v1/patients",
        headers={
            "Authorization": f"Bearer {ctx.viewer_token}",
            "Content-Type": "application/json",
        },
        content=b'{"full_name": "<script>alert(1)</script>", broken_json',
    )
    content_type = resp.headers.get("content-type", "")
    nosniff = resp.headers.get("x-content-type-options", "")
    passed = (
        resp.status_code == 422
        and "application/json" in content_type.lower()
        and nosniff.lower() == "nosniff"
    )
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "Malformed JSON with script payload must return JSON 422 with X-Content-Type-Options: nosniff.",
        ),
        failure_detail=None if passed else "Malformed JSON response lacked strict JSON/nosniff controls.",
    )


async def _test_input_004_oversized_payload_guard(ctx: ScanContext) -> TestExecutionOutcome:
    settings = get_settings()
    oversized = "A" * (settings.max_request_body_bytes + 2048)
    resp = await ctx.client.post(
        "/api/v1/patients",
        headers={
            "Authorization": f"Bearer {ctx.viewer_token}",
            "Content-Type": "application/json",
        },
        content=oversized.encode("utf-8"),
    )
    passed = resp.status_code == 413
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence={
            "request_method": "POST",
            "request_path": "/api/v1/patients",
            "payload_bytes_sent": len(oversized),
            "max_permitted_bytes": settings.max_request_body_bytes,
            "status_code": resp.status_code,
            "assertion": "Payloads exceeding max_request_body_bytes must be rejected with HTTP 413.",
        },
        failure_detail=None if passed else f"Oversized payload returned HTTP {resp.status_code}.",
    )


# ---------------------------------------------------------------------------
# 4. API Configuration Security Tests
# ---------------------------------------------------------------------------


async def _test_conf_001_security_headers(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.get("/api/v1/health")
    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    required = [
        "x-content-type-options",
        "x-frame-options",
        "content-security-policy",
        "referrer-policy",
        "strict-transport-security",
        "cache-control",
    ]
    missing = [h for h in required if h not in headers_lower]
    passed = len(missing) == 0 and headers_lower.get("x-content-type-options") == "nosniff"
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "API responses must enforce defensive security headers (CSP, HSTS, XFO, nosniff, no-store).",
            extra={"missing_headers": missing},
        ),
        failure_detail=None if passed else f"Missing security headers: {', '.join(missing)}.",
    )


async def _test_conf_002_cors_origin_restriction(ctx: ScanContext) -> TestExecutionOutcome:
    evil_origin = "https://malicious-origin.example"
    resp = await ctx.client.options(
        "/api/v1/patients",
        headers={
            "Origin": evil_origin,
            "Access-Control-Request-Method": "GET",
        },
    )
    acao = resp.headers.get("access-control-allow-origin", "")
    passed = acao not in {evil_origin, "*"}
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "CORS policy must not reflect arbitrary untrusted Origins or wildcard '*'.",
            extra={"tested_origin": evil_origin, "access_control_allow_origin": acao},
        ),
        failure_detail=None if passed else f"Insecure CORS header returned: {acao}",
    )


async def _test_conf_003_rate_limiting_headers(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.get("/api/v1/health")
    has_rl = (
        "x-ratelimit-limit" in {k.lower() for k in resp.headers.keys()}
        and "x-ratelimit-remaining" in {k.lower() for k in resp.headers.keys()}
    )
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if has_rl else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "API endpoints must enforce active Redis-backed rate-limiting policy headers.",
        ),
        failure_detail=None if has_rl else "Rate-limiting headers were absent on API response.",
    )


async def _test_conf_004_safe_error_hygiene(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.get(
        "/api/v1/patients/nonexistent-record-id-000",
        headers={"Authorization": f"Bearer {ctx.viewer_token}"},
    )
    body = resp.text.lower()
    leaks_trace = any(
        marker in body for marker in ("traceback", "sqlalchemy", "file \"", "line ", "psycopg")
    )
    has_req_id = "request_id" in body
    passed = resp.status_code == 404 and not leaks_trace and has_req_id
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "Error responses must use structured JSON with request_id and zero internal stack traces.",
            extra={"stack_trace_detected": leaks_trace},
        ),
        failure_detail=None if passed else "Error response leaked internal details or lacked request_id.",
    )


# ---------------------------------------------------------------------------
# 5. Business Logic Security Tests
# ---------------------------------------------------------------------------


async def _test_logic_001_invalid_workflow_transition(ctx: ScanContext) -> TestExecutionOutcome:
    # SCHEDULED -> COMPLETED directly without CONFIRMED is forbidden by clinical workflow state machine
    resp = await ctx.client.patch(
        f"/api/v1/appointments/{ctx.viewer_appointment_id}/status",
        headers={"Authorization": f"Bearer {ctx.viewer_token}"},
        json={"status": "COMPLETED"},
    )
    passed = resp.status_code == 409
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "Skipping mandatory workflow state (SCHEDULED -> COMPLETED) must be rejected with HTTP 409.",
        ),
        failure_detail=None if passed else f"Illegal workflow jump returned HTTP {resp.status_code}.",
    )


async def _test_logic_002_cross_owner_appointment_creation(ctx: ScanContext) -> TestExecutionOutcome:
    resp = await ctx.client.post(
        "/api/v1/appointments",
        headers={"Authorization": f"Bearer {ctx.viewer_token}"},
        json={
            "patient_id": ctx.developer_patient_id,
            "department": "Cardiology",
            "scheduled_for": "2027-01-15T10:00:00Z",
            "reason": "Cross-tenant appointment binding probe",
        },
    )
    passed = resp.status_code == 403
    return TestExecutionOutcome(
        status=TestExecutionStatus.PASS if passed else TestExecutionStatus.FAIL,
        evidence=_evidence(
            resp,
            "Creating an appointment referencing another user's PatientRecord must be blocked (HTTP 403).",
        ),
        failure_detail=None if passed else f"Cross-owner appointment returned HTTP {resp.status_code}.",
    )


# ---------------------------------------------------------------------------
# Master Test Registry
# ---------------------------------------------------------------------------

SECURITY_TEST_REGISTRY: list[RegisteredSecurityTest] = [
    RegisteredSecurityTest(
        test_id="AUTH-001",
        category=SecurityTestCategory.AUTHENTICATION,
        title="Unauthenticated Request Rejection on Clinical Resource",
        description="Verifies that protected clinical endpoints reject requests missing Bearer JWT credentials.",
        target_endpoint="/api/v1/patients",
        http_method="GET",
        methodology="Send an unauthenticated HTTP GET request to /api/v1/patients and verify HTTP 401.",
        severity=SeverityLevel.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe_id="CWE-306",
        owasp_category="API2:2023 Broken Authentication",
        business_impact="Unauthenticated exposure of protected API records leads to unauthorized data disclosure.",
        reproduction_steps="1. Issue GET /api/v1/patients without an Authorization header.\n2. Observe HTTP status code.",
        remediation_guidance="Enforce FastAPI authentication dependency (`Depends(get_current_user)`) across all non-public routes.",
        executor=_test_auth_001_missing_auth,
    ),
    RegisteredSecurityTest(
        test_id="AUTH-002",
        category=SecurityTestCategory.AUTHENTICATION,
        title="JWT Cryptographic Signature Integrity Verification",
        description="Verifies that access tokens with modified signature bytes are strictly rejected.",
        target_endpoint="/api/v1/users/me",
        http_method="GET",
        methodology="Mutate the signature segment of a valid JWT and send GET /api/v1/users/me.",
        severity=SeverityLevel.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cwe_id="CWE-347",
        owasp_category="API2:2023 Broken Authentication",
        business_impact="Failure to verify JWT signatures permits arbitrary identity forgery and account takeover.",
        reproduction_steps="1. Obtain a valid JWT.\n2. Alter the signature segment.\n3. Request GET /api/v1/users/me.",
        remediation_guidance="Verify JWT signatures using PyJWT with strong CSPRNG keys and explicit algorithm pinning.",
        executor=_test_auth_002_tampered_jwt_signature,
    ),
    RegisteredSecurityTest(
        test_id="AUTH-003",
        category=SecurityTestCategory.AUTHENTICATION,
        title="Expired Access Token Rejection",
        description="Verifies that JWTs past their `exp` timestamp cannot authenticate API calls.",
        target_endpoint="/api/v1/users/me",
        http_method="GET",
        methodology="Generate a properly signed JWT with a past `exp` claim and call GET /api/v1/users/me.",
        severity=SeverityLevel.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        cwe_id="CWE-613",
        owasp_category="API2:2023 Broken Authentication",
        business_impact="Accepting expired tokens extends the exploitation window of leaked credentials indefinitely.",
        reproduction_steps="1. Submit an expired Bearer JWT to GET /api/v1/users/me.\n2. Confirm HTTP 401 response.",
        remediation_guidance="Require and strictly enforce `exp`, `iat`, and `nbf` claims during JWT decoding.",
        executor=_test_auth_003_expired_jwt,
    ),
    RegisteredSecurityTest(
        test_id="AUTH-004",
        category=SecurityTestCategory.AUTHENTICATION,
        title="JWT `alg: none` Algorithm Downgrade Prevention",
        description="Ensures unsigned tokens specifying `alg: none` in the JOSE header are rejected.",
        target_endpoint="/api/v1/users/me",
        http_method="GET",
        methodology="Construct a JWT with header `{'alg':'none','typ':'JWT'}` and empty signature; verify HTTP 401.",
        severity=SeverityLevel.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cwe_id="CWE-327",
        owasp_category="API2:2023 Broken Authentication",
        business_impact="Algorithm confusion or `alg: none` acceptance allows unauthenticated privilege forgery.",
        reproduction_steps="1. Encode an unsigned `alg: none` token claiming Administrator role.\n2. Call GET /api/v1/users/me.",
        remediation_guidance="Inspect JOSE header `alg` against an explicit server allowlist before decoding.",
        executor=_test_auth_004_alg_none_jwt,
    ),
    RegisteredSecurityTest(
        test_id="AUTH-005",
        category=SecurityTestCategory.AUTHENTICATION,
        title="Refresh Token Rotation & Replay Family Revocation",
        description="Verifies that replaying a rotated refresh token is rejected and revokes the active token family.",
        target_endpoint="/api/v1/auth/refresh",
        http_method="POST",
        methodology="Authenticate, rotate refresh token once, replay the prior token, and confirm both tokens are invalidated.",
        severity=SeverityLevel.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cwe_id="CWE-294",
        owasp_category="API2:2023 Broken Authentication",
        business_impact="Without refresh token rotation and reuse detection, stolen refresh tokens enable persistent access.",
        reproduction_steps="1. Login and capture RT1.\n2. Rotate RT1 -> RT2.\n3. Replay RT1 and verify RT2 is also revoked.",
        remediation_guidance="Track refresh token families (`token_family_id`) and revoke all family sessions upon replay detection.",
        executor=_test_auth_005_refresh_token_reuse_revocation,
    ),
    RegisteredSecurityTest(
        test_id="AUTHZ-001",
        category=SecurityTestCategory.AUTHORIZATION,
        title="Broken Object Level Authorization (BOLA / IDOR) on Patient Records",
        description="Verifies that an authenticated user cannot read another user's synthetic PatientRecord by ID.",
        target_endpoint="/api/v1/patients/{patient_id}",
        http_method="GET",
        methodology="Authenticate as Viewer and request a PatientRecord UUID owned by Developer; expect HTTP 403.",
        severity=SeverityLevel.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe_id="CWE-639",
        owasp_category="API1:2023 Broken Object Level Authorization",
        business_impact="Horizontal privilege escalation exposes confidential patient records across tenant/user boundaries.",
        reproduction_steps="1. Authenticate as `viewer`.\n2. Request GET /api/v1/patients/{developer_patient_id}.",
        remediation_guidance="Validate object ownership (`record.owner_user_id == current_user.id`) on every object lookup.",
        executor=_test_authz_001_bola_patient_isolation,
    ),
    RegisteredSecurityTest(
        test_id="AUTHZ-002",
        category=SecurityTestCategory.AUTHORIZATION,
        title="Broken Function Level Authorization (BFLA) on Admin User Directory",
        description="Verifies that non-administrative roles cannot invoke `/api/v1/admin/users`.",
        target_endpoint="/api/v1/admin/users",
        http_method="GET",
        methodology="Authenticate as Viewer and send GET /api/v1/admin/users; verify HTTP 403 Forbidden.",
        severity=SeverityLevel.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        cwe_id="CWE-285",
        owasp_category="API5:2023 Broken Function Level Authorization",
        business_impact="Unprotected administrative functions expose user directories and privilege management controls.",
        reproduction_steps="1. Authenticate with `Viewer` role.\n2. Request GET /api/v1/admin/users.",
        remediation_guidance="Apply explicit role guards (`Depends(require_roles(UserRole.ADMINISTRATOR))`) on admin routers.",
        executor=_test_authz_002_bfla_admin_endpoint,
    ),
    RegisteredSecurityTest(
        test_id="AUTHZ-003",
        category=SecurityTestCategory.AUTHORIZATION,
        title="Mass-Assignment Vertical Role Escalation Prevention",
        description="Verifies that injecting `role: Administrator` into user profile updates is rejected.",
        target_endpoint="/api/v1/users/me",
        http_method="PATCH",
        methodology="Send PATCH /api/v1/users/me with unauthorized `role` and `is_active` fields; expect HTTP 422.",
        severity=SeverityLevel.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        cwe_id="CWE-915",
        owasp_category="API3:2023 Broken Object Property Level Authorization",
        business_impact="Mass assignment on identity endpoints allows low-privilege users to self-assign Administrator rights.",
        reproduction_steps="1. Authenticate as `viewer`.\n2. PATCH /api/v1/users/me with `{'full_name':'x','role':'Administrator'}`.",
        remediation_guidance="Use dedicated input DTOs with `ConfigDict(extra='forbid')` excluding privileged attributes.",
        executor=_test_authz_003_mass_assignment_role_escalation,
    ),
    RegisteredSecurityTest(
        test_id="TRAIN-BOLA-001",
        category=SecurityTestCategory.AUTHORIZATION,
        title="Training Fixture — BOLA Ownership Verification on Isolated Endpoint",
        description="Assesses the isolated training fixture endpoint to demonstrate live BOLA detection and verified remediation.",
        target_endpoint="/api/v1/training/bola-fixture/patients/{patient_id}",
        http_method="GET",
        methodology="When training fixtures are enabled, attempt cross-user synthetic patient lookup as Viewer and verify HTTP 403.",
        severity=SeverityLevel.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe_id="CWE-639",
        owasp_category="API1:2023 Broken Object Level Authorization",
        business_impact="Missing object-level ownership checks allow any authenticated user to enumerate synthetic clinical records by UUID.",
        reproduction_steps=(
            "1. Enable local training fixtures in Security Settings.\n"
            "2. Authenticate as `viewer` and call GET /api/v1/training/bola-fixture/patients/{developer_patient_id}.\n"
            "3. Observe HTTP 200 cross-user exposure when unpatched vs HTTP 403 once ownership enforcement is enabled."
        ),
        remediation_guidance=(
            "Enforce `enforce_resource_ownership()` comparing `record.owner_user_id` against `current_user.id` "
            "(or disable the training fixture), then run Automated Remediation Retest to verify."
        ),
        executor=_test_train_bola_001_fixture,
        targets_training_fixture=True,
    ),
    RegisteredSecurityTest(
        test_id="INPUT-001",
        category=SecurityTestCategory.INPUT_VALIDATION,
        title="SQL Injection Tautology Probe Resistance on Search Filter",
        description="Verifies parameterized SQL query binding on `/api/v1/patients?search=` against boolean tautology probes.",
        target_endpoint="/api/v1/patients",
        http_method="GET",
        methodology="Pass `' OR '1'='1' --` in `search` query parameter as Viewer and confirm zero cross-user data or SQL errors.",
        severity=SeverityLevel.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        cwe_id="CWE-89",
        owasp_category="API8:2023 Security Misconfiguration",
        business_impact="SQL injection enables full database disclosure, unauthorized record tampering, and authentication bypass.",
        reproduction_steps="1. Send GET /api/v1/patients?search=%27%20OR%20%271%27%3D%271%27%20--\n2. Verify bound literal behavior.",
        remediation_guidance="Use SQLAlchemy ORM bound parameters exclusively; prohibit raw SQL string interpolation.",
        executor=_test_input_001_sqli_parameterized_search,
    ),
    RegisteredSecurityTest(
        test_id="INPUT-002",
        category=SecurityTestCategory.INPUT_VALIDATION,
        title="Schema Type Validation & Operator Object Rejection",
        description="Verifies rejection of unexpected nested NoSQL-style operator dicts and malformed clinical formats.",
        target_endpoint="/api/v1/patients",
        http_method="POST",
        methodology="Submit nested `{'$ne': null}` object and invalid blood_type/DOB patterns; expect HTTP 422.",
        severity=SeverityLevel.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        cwe_id="CWE-20",
        owasp_category="API8:2023 Security Misconfiguration",
        business_impact="Weak input typing leads to query operator injection, data corruption, and downstream deserialization bugs.",
        reproduction_steps="1. POST invalid types and operator objects to /api/v1/patients.\n2. Confirm HTTP 422 response.",
        remediation_guidance="Enforce strict Pydantic v2 scalar field types, regex patterns, and length constraints.",
        executor=_test_input_002_schema_type_and_operator_injection,
    ),
    RegisteredSecurityTest(
        test_id="INPUT-003",
        category=SecurityTestCategory.INPUT_VALIDATION,
        title="Malformed JSON & XSS Content-Type Sniffing Mitigation",
        description="Verifies safe handling of broken JSON containing HTML/script tags with `application/json` + `nosniff`.",
        target_endpoint="/api/v1/patients",
        http_method="POST",
        methodology="Send truncated JSON containing `<script>` payload and verify HTTP 422 JSON + `X-Content-Type-Options: nosniff`.",
        severity=SeverityLevel.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        cwe_id="CWE-79",
        owasp_category="API8:2023 Security Misconfiguration",
        business_impact="Reflecting raw input in non-JSON error responses without `nosniff` can enable reflected XSS.",
        reproduction_steps="1. POST malformed JSON with `<script>` tag.\n2. Verify JSON Content-Type and nosniff header.",
        remediation_guidance="Always return structured `application/json` error payloads with `X-Content-Type-Options: nosniff`.",
        executor=_test_input_003_malformed_json_and_xss_nosniff,
    ),
    RegisteredSecurityTest(
        test_id="INPUT-004",
        category=SecurityTestCategory.INPUT_VALIDATION,
        title="Oversized Request Payload Rejection (Resource Consumption Guard)",
        description="Verifies that request bodies exceeding the configured byte threshold are rejected with HTTP 413.",
        target_endpoint="/api/v1/patients",
        http_method="POST",
        methodology="Transmit a body exceeding `max_request_body_bytes` and assert HTTP 413 Content Too Large.",
        severity=SeverityLevel.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        cwe_id="CWE-770",
        owasp_category="API4:2023 Unrestricted Resource Consumption",
        business_impact="Unbounded request payloads allow memory exhaustion and application-layer denial of service.",
        reproduction_steps="1. Send >256 KB body to POST /api/v1/patients.\n2. Confirm immediate HTTP 413 rejection.",
        remediation_guidance="Enforce strict payload byte caps at the reverse proxy and ASGI middleware layers.",
        executor=_test_input_004_oversized_payload_guard,
    ),
    RegisteredSecurityTest(
        test_id="CONF-001",
        category=SecurityTestCategory.CONFIGURATION,
        title="Mandatory HTTP Security Headers Enforcement",
        description="Checks API responses for CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Cache-Control.",
        target_endpoint="/api/v1/health",
        http_method="GET",
        methodology="Issue GET /api/v1/health and audit defensive HTTP response headers.",
        severity=SeverityLevel.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        cwe_id="CWE-693",
        owasp_category="API8:2023 Security Misconfiguration",
        business_impact="Missing defensive headers expose APIs and clients to clickjacking, MIME sniffing, and sensitive caching.",
        reproduction_steps="1. Inspect HTTP response headers on GET /api/v1/health.",
        remediation_guidance="Inject standardized security headers in ASGI middleware and edge reverse proxies.",
        executor=_test_conf_001_security_headers,
    ),
    RegisteredSecurityTest(
        test_id="CONF-002",
        category=SecurityTestCategory.CONFIGURATION,
        title="Strict CORS Origin Allowlist Enforcement",
        description="Verifies that untrusted cross-origin `Origin` headers are never reflected or wildcard-permitted.",
        target_endpoint="/api/v1/patients",
        http_method="OPTIONS",
        methodology="Send CORS preflight with `Origin: https://malicious-origin.example` and inspect `Access-Control-Allow-Origin`.",
        severity=SeverityLevel.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        cwe_id="CWE-942",
        owasp_category="API8:2023 Security Misconfiguration",
        business_impact="Permissive CORS with credentials allows malicious websites to read authenticated API responses.",
        reproduction_steps="1. Send OPTIONS /api/v1/patients with an untrusted Origin header.",
        remediation_guidance="Configure explicit trusted origins in `CORSMiddleware` and prohibit wildcard `*`.",
        executor=_test_conf_002_cors_origin_restriction,
    ),
    RegisteredSecurityTest(
        test_id="CONF-003",
        category=SecurityTestCategory.CONFIGURATION,
        title="Active Rate-Limiting Policy Verification",
        description="Verifies that Redis-backed rate-limiting middleware enforces quotas and emits `X-RateLimit-*` headers.",
        target_endpoint="/api/v1/health",
        http_method="GET",
        methodology="Request GET /api/v1/health and verify `X-RateLimit-Limit` and `X-RateLimit-Remaining` headers.",
        severity=SeverityLevel.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        cwe_id="CWE-799",
        owasp_category="API4:2023 Unrestricted Resource Consumption",
        business_impact="Missing rate limits expose authentication and data endpoints to credential stuffing and scraping.",
        reproduction_steps="1. Check `X-RateLimit-*` headers and verify rate-limit middleware is enabled.",
        remediation_guidance="Enable Redis-backed per-IP, per-user, and stricter authentication rate limits.",
        executor=_test_conf_003_rate_limiting_headers,
    ),
    RegisteredSecurityTest(
        test_id="CONF-004",
        category=SecurityTestCategory.CONFIGURATION,
        title="Safe Error Handling & Stack Trace Suppression",
        description="Verifies error responses return structured correlation IDs without exposing Python or SQL tracebacks.",
        target_endpoint="/api/v1/patients/{patient_id}",
        http_method="GET",
        methodology="Trigger HTTP 404 on a nonexistent resource ID and scan body for internal framework/traceback leaks.",
        severity=SeverityLevel.LOW,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
        cwe_id="CWE-209",
        owasp_category="API8:2023 Security Misconfiguration",
        business_impact="Verbose error traces disclose library versions, file paths, and SQL schema internals to attackers.",
        reproduction_steps="1. Request a nonexistent patient ID.\n2. Inspect JSON error body for stack trace strings.",
        remediation_guidance="Register centralized FastAPI exception handlers returning generic messages and `request_id`.",
        executor=_test_conf_004_safe_error_hygiene,
    ),
    RegisteredSecurityTest(
        test_id="LOGIC-001",
        category=SecurityTestCategory.BUSINESS_LOGIC,
        title="Clinical Appointment State-Machine Bypass Prevention",
        description="Verifies that appointments cannot jump directly from `SCHEDULED` to `COMPLETED` without confirmation.",
        target_endpoint="/api/v1/appointments/{appointment_id}/status",
        http_method="PATCH",
        methodology="Attempt PATCH status=`COMPLETED` on a `SCHEDULED` appointment and verify HTTP 409 Conflict.",
        severity=SeverityLevel.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        cwe_id="CWE-840",
        owasp_category="API6:2023 Unrestricted Access to Sensitive Business Flows",
        business_impact="Skipping mandatory workflow states undermines clinical audit trails and billing integrity.",
        reproduction_steps="1. Select a `SCHEDULED` appointment.\n2. PATCH `/status` with `{'status':'COMPLETED'}`.",
        remediation_guidance="Enforce an explicit server-side finite state machine (`ALLOWED_APPOINTMENT_TRANSITIONS`).",
        executor=_test_logic_001_invalid_workflow_transition,
    ),
    RegisteredSecurityTest(
        test_id="LOGIC-002",
        category=SecurityTestCategory.BUSINESS_LOGIC,
        title="Cross-Tenant Relational Ownership Consistency on Appointment Creation",
        description="Verifies that a user cannot create an appointment bound to another user's `patient_id`.",
        target_endpoint="/api/v1/appointments",
        http_method="POST",
        methodology="Authenticate as Viewer and POST /api/v1/appointments referencing Developer's PatientRecord ID; expect HTTP 403.",
        severity=SeverityLevel.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
        cwe_id="CWE-639",
        owasp_category="API1:2023 Broken Object Level Authorization",
        business_impact="Inconsistent authorization across related endpoints lets attackers mutate or attach records to foreign objects.",
        reproduction_steps="1. Authenticate as `viewer`.\n2. POST /api/v1/appointments with `developer`'s `patient_id`.",
        remediation_guidance="Verify caller ownership of referenced foreign-key entities (`patient_id`) prior to insert.",
        executor=_test_logic_002_cross_owner_appointment_creation,
    ),
]

REGISTRY_BY_ID: dict[str, RegisteredSecurityTest] = {t.test_id: t for t in SECURITY_TEST_REGISTRY}
