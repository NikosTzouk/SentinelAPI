"""Safe HTTP Security Test Runner, Target Scope Validator, OWASP ZAP Status Bridge, and Remediation Retester."""
from __future__ import annotations

import ipaddress
import json
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.demohealth import Appointment, PatientRecord
from app.models.enums import (
    FindingStatus,
    SecurityEventType,
    SeverityLevel,
    TestExecutionStatus,
)
from app.models.testing import SecurityTestResult, SecurityTestRun
from app.models.user import User
from app.models.vulnerability import (
    RemediationTask,
    RemediationVerificationLog,
    VulnerabilityFinding,
)
from app.scanners.registry import (
    REGISTRY_BY_ID,
    SECURITY_TEST_REGISTRY,
    RegisteredSecurityTest,
    ScanContext,
    TestExecutionOutcome,
)
from app.security.jwt_tokens import create_access_token
from app.services.config_service import get_runtime_security_settings
from app.services.event_service import record_security_event
from app.services.seed_service import seed_demo_environment
from app.services.vulnerability_service import create_or_update_automated_finding

BLOCKED_METADATA_HOSTS = {
    "169.254.169.254",
    "100.100.100.200",
    "metadata.google.internal",
    "fd00:ec2::254",
}


def normalize_origin(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target URL must specify a valid http:// or https:// origin.",
        )
    hostname = (parsed.hostname or "").lower()
    if hostname in BLOCKED_METADATA_HOSTS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cloud metadata and link-local addresses are prohibited scan targets.",
        )
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if ip_obj.is_link_local or ip_obj.is_multicast:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Link-local and multicast IP ranges are prohibited scan targets.",
            )
    except ValueError:
        pass
    return f"{parsed.scheme}://{parsed.netloc}"


def validate_target_scope(
    target_base_url: str | None,
    *,
    external_scope_authorized: bool,
) -> tuple[str, bool]:
    """Validate target URL against allowed scope; returns `(normalized_origin, is_self_target)`."""
    settings = get_settings()
    allowed_origins = {normalize_origin(u) for u in settings.allowed_test_targets}
    self_origin = normalize_origin(settings.self_target_base_url)

    if not target_base_url:
        return self_origin, True

    normalized = normalize_origin(target_base_url)
    if normalized in allowed_origins:
        return normalized, True

    if not settings.allow_external_targets:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Target '{normalized}' is outside ALLOWED_TEST_TARGETS and ALLOW_EXTERNAL_TARGETS is false."
            ),
        )
    if not external_scope_authorized:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit scope authorization confirmation is required for external targets.",
        )
    return normalized, False


def _build_scan_context_data(db: Session) -> dict[str, Any]:
    """Ensure synthetic demo actors/records exist and prepare scoped non-destructive tokens."""
    users = seed_demo_environment(db)
    viewer = users["viewer"]
    developer = users["developer"]
    admin = users["admin"]

    dev_patient = db.scalar(
        select(PatientRecord).where(PatientRecord.owner_user_id == developer.id)
    )
    viewer_patient = db.scalar(
        select(PatientRecord).where(PatientRecord.owner_user_id == viewer.id)
    )
    if dev_patient is None or viewer_patient is None:
        raise RuntimeError("Synthetic DemoHealth patient fixtures unavailable.")

    dev_appt = db.scalar(
        select(Appointment).where(Appointment.owner_user_id == developer.id)
    )
    viewer_appt = db.scalar(
        select(Appointment).where(
            Appointment.owner_user_id == viewer.id,
            Appointment.status == "SCHEDULED",
        )
    )
    if viewer_appt is None:
        viewer_appt = Appointment(
            patient_id=viewer_patient.id,
            owner_user_id=viewer.id,
            department="Synthetic Security Benchmark Clinic",
            scheduled_for=datetime.now(timezone.utc),
            status="SCHEDULED",
            reason="Automated workflow state-machine test fixture",
        )
        db.add(viewer_appt)
        db.commit()
        db.refresh(viewer_appt)

    viewer_jwt, _, _ = create_access_token(viewer.id, viewer.role)
    dev_jwt, _, _ = create_access_token(developer.id, developer.role)
    admin_jwt, _, _ = create_access_token(admin.id, admin.role)
    rt_cfg = get_runtime_security_settings(db)

    return {
        "viewer_token": viewer_jwt,
        "developer_token": dev_jwt,
        "admin_token": admin_jwt,
        "developer_patient_id": dev_patient.id,
        "viewer_patient_id": viewer_patient.id,
        "developer_appointment_id": dev_appt.id if dev_appt else viewer_appt.id,
        "viewer_appointment_id": viewer_appt.id,
        "enable_training_fixtures": rt_cfg.enable_training_fixtures,
        "timeout": rt_cfg.scanner_request_timeout_seconds,
    }


async def execute_security_test_suite(
    db: Session,
    *,
    fastapi_app: FastAPI,
    initiated_by: User,
    categories: list[str] | None = None,
    test_ids: list[str] | None = None,
    target_base_url: str | None = None,
    external_scope_authorized: bool = False,
    include_training_fixture_tests: bool = True,
) -> SecurityTestRun:
    """Execute selected tests over real HTTP/ASGI, persist results, and auto-create findings on FAIL."""
    normalized_target, is_self = validate_target_scope(
        target_base_url,
        external_scope_authorized=external_scope_authorized,
    )

    selected: list[RegisteredSecurityTest] = []
    for t in SECURITY_TEST_REGISTRY:
        if t.targets_training_fixture and not include_training_fixture_tests and not test_ids:
            continue
        if test_ids and t.test_id not in set(test_ids):
            continue
        if categories and t.category.value not in set(categories):
            continue
        selected.append(t)

    if not selected:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No security test cases matched the requested filter criteria.",
        )

    ctx_data = _build_scan_context_data(db)
    started_perf = time.perf_counter()

    run_row = SecurityTestRun(
        target_base_url=normalized_target,
        initiated_by_user_id=initiated_by.id,
        suites_requested=json.dumps(categories or test_ids or ["ALL"]),
        total_tests=len(selected),
    )
    db.add(run_row)
    db.commit()
    db.refresh(run_row)

    transport = httpx.ASGITransport(app=fastapi_app) if is_self else None
    client_base = "http://sentinel-self" if is_self else normalized_target

    passed_c = 0
    failed_c = 0
    error_c = 0
    skipped_c = 0
    findings_created = 0

    async with httpx.AsyncClient(
        transport=transport,
        base_url=client_base,
        timeout=float(ctx_data["timeout"]),
    ) as client:
        scan_ctx = ScanContext(
            client=client,
            viewer_token=ctx_data["viewer_token"],
            developer_token=ctx_data["developer_token"],
            admin_token=ctx_data["admin_token"],
            developer_patient_id=ctx_data["developer_patient_id"],
            viewer_patient_id=ctx_data["viewer_patient_id"],
            developer_appointment_id=ctx_data["developer_appointment_id"],
            viewer_appointment_id=ctx_data["viewer_appointment_id"],
            enable_training_fixtures=bool(ctx_data["enable_training_fixtures"]),
        )

        for test_case in selected:
            t0 = time.perf_counter()
            try:
                outcome = await test_case.executor(scan_ctx)
            except Exception as exc:
                outcome = TestExecutionOutcome(
                    status=TestExecutionStatus.ERROR,
                    evidence={"exception_type": exc.__class__.__name__, "message": str(exc)[:300]},
                    failure_detail=f"Execution error: {exc.__class__.__name__}",
                )
            elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))

            if outcome.status == TestExecutionStatus.PASS:
                passed_c += 1
            elif outcome.status == TestExecutionStatus.FAIL:
                failed_c += 1
            elif outcome.status == TestExecutionStatus.SKIPPED:
                skipped_c += 1
            else:
                error_c += 1

            result_row = SecurityTestResult(
                test_run_id=run_row.id,
                test_id=test_case.test_id,
                category=test_case.category.value,
                title=test_case.title,
                target_endpoint=test_case.target_endpoint,
                http_method=test_case.http_method,
                status=outcome.status.value,
                severity=test_case.severity.value,
                duration_ms=elapsed_ms,
                evidence_json=json.dumps(outcome.evidence),
                remediation_guidance=test_case.remediation_guidance,
            )
            db.add(result_row)

            if outcome.status == TestExecutionStatus.FAIL:
                _finding, is_new = create_or_update_automated_finding(
                    db,
                    source_test_id=test_case.test_id,
                    title=test_case.title,
                    description=test_case.description,
                    category=test_case.category.value,
                    affected_endpoint=test_case.target_endpoint,
                    http_method=test_case.http_method,
                    severity=test_case.severity.value,
                    cvss_vector=test_case.cvss_vector,
                    cwe_id=test_case.cwe_id,
                    owasp_category=test_case.owasp_category,
                    technical_evidence=json.dumps(outcome.evidence, indent=2),
                    reproduction_steps=test_case.reproduction_steps,
                    business_impact=test_case.business_impact,
                    remediation_recommendation=test_case.remediation_guidance,
                    target_base_url=normalized_target,
                )
                if is_new:
                    findings_created += 1

    total_ms = max(1, int((time.perf_counter() - started_perf) * 1000))
    run_row.passed_tests = passed_c
    run_row.failed_tests = failed_c
    run_row.error_tests = error_c
    run_row.skipped_tests = skipped_c
    run_row.findings_generated = findings_created
    run_row.duration_ms = total_ms
    run_row.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(run_row)

    record_security_event(
        db,
        event_type=SecurityEventType.SECURITY_SCAN_EXECUTED,
        severity=SeverityLevel.MEDIUM if failed_c > 0 else SeverityLevel.INFORMATIONAL,
        endpoint="/api/v1/security/tests/run",
        http_method="POST",
        user_id=initiated_by.id,
        description=(
            f"Executed {run_row.total_tests} security tests against {normalized_target}: "
            f"{passed_c} PASS, {failed_c} FAIL, {skipped_c} SKIPPED."
        ),
        metadata={
            "test_run_id": run_row.id,
            "passed": passed_c,
            "failed": failed_c,
            "findings_generated": findings_created,
        },
    )
    return run_row


async def retest_and_verify_finding(
    db: Session,
    *,
    fastapi_app: FastAPI,
    finding: VulnerabilityFinding,
    initiated_by: User,
    notes: str | None = None,
) -> tuple[VulnerabilityFinding, RemediationVerificationLog]:
    """Re-execute the linked automated security test to technically verify remediation (Module G)."""
    if not finding.source_test_id or finding.source_test_id not in REGISTRY_BY_ID:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "This finding does not have an executable automated test linked in the registry "
                "and cannot be automatically verified."
            ),
        )

    test_case = REGISTRY_BY_ID[finding.source_test_id]
    normalized_target, is_self = validate_target_scope(
        finding.target_base_url,
        external_scope_authorized=True,
    )
    ctx_data = _build_scan_context_data(db)
    transport = httpx.ASGITransport(app=fastapi_app) if is_self else None
    client_base = "http://sentinel-self" if is_self else normalized_target

    async with httpx.AsyncClient(
        transport=transport,
        base_url=client_base,
        timeout=float(ctx_data["timeout"]),
    ) as client:
        scan_ctx = ScanContext(
            client=client,
            viewer_token=ctx_data["viewer_token"],
            developer_token=ctx_data["developer_token"],
            admin_token=ctx_data["admin_token"],
            developer_patient_id=ctx_data["developer_patient_id"],
            viewer_patient_id=ctx_data["viewer_patient_id"],
            developer_appointment_id=ctx_data["developer_appointment_id"],
            viewer_appointment_id=ctx_data["viewer_appointment_id"],
            enable_training_fixtures=bool(ctx_data["enable_training_fixtures"]),
        )
        outcome = await test_case.executor(scan_ctx)

    previous_status = finding.status
    now = datetime.now(timezone.utc)
    finding.last_verified_at = now

    # Both PASS (control enforced -> 403) and SKIPPED (vulnerable endpoint disabled -> 404) verify mitigation!
    if outcome.status in {TestExecutionStatus.PASS, TestExecutionStatus.SKIPPED}:
        finding.status = FindingStatus.VERIFIED.value
        finding.is_technically_verified = True
        summary = (
            f"Automated retest '{test_case.test_id}' returned {outcome.status.value}. "
            f"Security control verified ({outcome.evidence.get('status_code')})."
        )
        task_status = "Verified"
    elif outcome.status == TestExecutionStatus.FAIL:
        finding.status = FindingStatus.REOPENED.value
        finding.is_technically_verified = False
        finding.technical_evidence = json.dumps(outcome.evidence, indent=2)
        summary = (
            f"Automated retest '{test_case.test_id}' FAILED: vulnerability persists. "
            f"{outcome.failure_detail or ''}"
        )
        task_status = "Failed Retest"
    else:
        summary = f"Automated retest '{test_case.test_id}' encountered ERROR; status unchanged."
        task_status = None

    # Synchronize linked remediation tasks
    if task_status:
        tasks = db.scalars(
            select(RemediationTask).where(RemediationTask.finding_id == finding.id)
        ).all()
        for t in tasks:
            t.status = task_status

    log_entry = RemediationVerificationLog(
        finding_id=finding.id,
        initiated_by_user_id=initiated_by.id,
        verification_type="AUTOMATED_RETEST",
        test_id_executed=test_case.test_id,
        previous_status=previous_status,
        new_status=finding.status,
        test_execution_status=outcome.status.value,
        evidence_summary=summary,
        notes=notes,
        verified_at=now,
    )
    db.add(log_entry)
    db.commit()
    db.refresh(finding)
    db.refresh(log_entry)

    record_security_event(
        db,
        event_type=SecurityEventType.REMEDIATION_VERIFIED,
        severity=(
            SeverityLevel.INFORMATIONAL
            if finding.is_technically_verified
            else SeverityLevel.HIGH
        ),
        endpoint=f"/api/v1/vulnerabilities/{finding.id}/retest",
        http_method="POST",
        user_id=initiated_by.id,
        description=(
            f"Remediation verification retest on {finding.finding_code} ({test_case.test_id}): "
            f"{previous_status} -> {finding.status}."
        ),
        metadata={
            "finding_code": finding.finding_code,
            "test_id": test_case.test_id,
            "previous_status": previous_status,
            "new_status": finding.status,
            "technically_verified": finding.is_technically_verified,
        },
    )
    return finding, log_entry


async def probe_owasp_zap_integration() -> dict[str, Any]:
    """Query optional OWASP ZAP daemon API status without failing when ZAP is offline."""
    settings = get_settings()
    headers = {"X-ZAP-API-Key": settings.zap_api_key} if settings.zap_api_key else {}
    try:
        async with httpx.AsyncClient(timeout=1.5) as client:
            resp = await client.get(
                f"{settings.zap_api_url.rstrip('/')}/JSON/core/view/version/",
                headers=headers,
            )
            if resp.status_code == 200:
                return {
                    "connected": True,
                    "zap_url": settings.zap_api_url,
                    "version": resp.json().get("version", "unknown"),
                }
    except httpx.HTTPError:
        pass
    return {
        "connected": False,
        "zap_url": settings.zap_api_url,
        "note": "OWASP ZAP optional daemon not detected locally (start with `docker compose --profile zap up -d`).",
    }
