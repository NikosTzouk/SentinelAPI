"""Security Operations API: Overview Metrics, Testing Engine, Findings, Remediation, Events, and PDF Reports."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.models.enums import FindingStatus, SeverityLevel, UserRole
from app.models.monitoring import SecurityEvent, SecurityReportRecord
from app.models.testing import SecurityTestResult, SecurityTestRun
from app.models.user import User
from app.models.vulnerability import (
    RemediationTask,
    RemediationVerificationLog,
    VulnerabilityFinding,
)
from app.scanners.registry import SECURITY_TEST_REGISTRY
from app.scanners.runner import (
    execute_security_test_suite,
    probe_owasp_zap_integration,
    retest_and_verify_finding,
)
from app.schemas.api_schemas import (
    FindingCreateRequest,
    FindingUpdateRequest,
    GenerateReportRequest,
    RemediationTaskCreateRequest,
    RemediationTaskUpdateRequest,
    RetestFindingRequest,
    RunTestsRequest,
    TestCaseDescriptor,
    TestResultResponse,
    TestRunResponse,
)
from app.security.rbac import get_current_user, require_roles
from app.services.event_service import get_event_aggregations
from app.services.report_service import (
    compute_security_posture_score,
    generate_security_pdf_report,
)
from app.services.vulnerability_service import (
    create_manual_finding,
    update_finding_manual_workflow,
)

router = APIRouter(tags=["Security Operations & Verification"])


def _serialize_finding(finding: VulnerabilityFinding, db: Session) -> dict[str, Any]:
    assignee_name: str | None = None
    if finding.assigned_to_user_id:
        u = db.get(User, finding.assigned_to_user_id)
        assignee_name = u.username if u else None

    return {
        "id": finding.id,
        "finding_code": finding.finding_code,
        "source_test_id": finding.source_test_id,
        "is_automated_finding": finding.is_automated_finding,
        "title": finding.title,
        "description": finding.description,
        "category": finding.category,
        "affected_endpoint": finding.affected_endpoint,
        "http_method": finding.http_method,
        "severity": finding.severity,
        "cvss_vector": finding.cvss_vector,
        "cvss_score": finding.cvss_score,
        "cwe_id": finding.cwe_id,
        "owasp_category": finding.owasp_category,
        "technical_evidence": finding.technical_evidence,
        "reproduction_steps": finding.reproduction_steps,
        "business_impact": finding.business_impact,
        "remediation_recommendation": finding.remediation_recommendation,
        "status": finding.status,
        "is_technically_verified": finding.is_technically_verified,
        "assigned_to_user_id": finding.assigned_to_user_id,
        "assigned_to_username": assignee_name,
        "target_base_url": finding.target_base_url,
        "discovered_at": finding.discovered_at,
        "last_verified_at": finding.last_verified_at,
        "updated_at": finding.updated_at,
    }


def _serialize_test_run(run: SecurityTestRun, db: Session) -> TestRunResponse:
    results = db.scalars(
        select(SecurityTestResult)
        .where(SecurityTestResult.test_run_id == run.id)
        .order_by(SecurityTestResult.test_id.asc())
    ).all()
    return TestRunResponse(
        id=run.id,
        target_base_url=run.target_base_url,
        total_tests=run.total_tests,
        passed_tests=run.passed_tests,
        failed_tests=run.failed_tests,
        error_tests=run.error_tests,
        skipped_tests=run.skipped_tests,
        findings_generated=run.findings_generated,
        duration_ms=run.duration_ms,
        started_at=run.started_at,
        completed_at=run.completed_at,
        results=[
            TestResultResponse(
                id=r.id,
                test_id=r.test_id,
                category=r.category,
                title=r.title,
                target_endpoint=r.target_endpoint,
                http_method=r.http_method,
                status=r.status,
                severity=r.severity,
                duration_ms=r.duration_ms,
                evidence=json.loads(r.evidence_json or "{}"),
                remediation_guidance=r.remediation_guidance,
                executed_at=r.executed_at,
            )
            for r in results
        ],
    )


# ---------------------------------------------------------------------------
# 1. Overview Dashboard Metrics (100% Real Backend Data)
# ---------------------------------------------------------------------------


@router.get("/dashboard/overview")
def get_dashboard_overview(
    request: Request,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    total_endpoints = sum(
        len([m for m in getattr(route, "methods", set()) if m not in {"HEAD", "OPTIONS"}])
        for route in request.app.routes
        if getattr(route, "path", "").startswith("/api/")
    )

    latest_run = db.scalar(
        select(SecurityTestRun).order_by(SecurityTestRun.started_at.desc()).limit(1)
    )
    all_findings = list(
        db.scalars(
            select(VulnerabilityFinding).order_by(VulnerabilityFinding.discovered_at.desc())
        ).all()
    )

    open_statuses = {
        FindingStatus.OPEN.value,
        FindingStatus.IN_PROGRESS.value,
        FindingStatus.REOPENED.value,
    }
    open_vulns = sum(1 for f in all_findings if f.status in open_statuses)
    critical_vulns = sum(
        1
        for f in all_findings
        if f.status in open_statuses and f.severity == SeverityLevel.CRITICAL.value
    )
    verified_vulns = sum(1 for f in all_findings if f.status == FindingStatus.VERIFIED.value)
    total_findings = len(all_findings)
    remediation_progress_pct = (
        round((verified_vulns / total_findings) * 100) if total_findings > 0 else 100
    )

    severity_chart = [
        {
            "severity": sev.value,
            "count": sum(1 for f in all_findings if f.severity == sev.value),
            "open": sum(
                1 for f in all_findings if f.severity == sev.value and f.status in open_statuses
            ),
        }
        for sev in SeverityLevel
    ]

    # Latest execution breakdown per category
    category_results: list[dict[str, Any]] = []
    if latest_run:
        run_results = db.scalars(
            select(SecurityTestResult).where(SecurityTestResult.test_run_id == latest_run.id)
        ).all()
        cats = sorted({r.category for r in run_results})
        for c in cats:
            c_rows = [r for r in run_results if r.category == c]
            category_results.append(
                {
                    "category": c,
                    "passed": sum(1 for r in c_rows if r.status == "PASS"),
                    "failed": sum(1 for r in c_rows if r.status == "FAIL"),
                    "skipped": sum(1 for r in c_rows if r.status == "SKIPPED"),
                }
            )

    total_events = db.scalar(select(func.count(SecurityEvent.id))) or 0
    recent_events = db.scalars(
        select(SecurityEvent).order_by(SecurityEvent.created_at.desc()).limit(8)
    ).all()
    recent_verifications = db.scalars(
        select(RemediationVerificationLog)
        .order_by(RemediationVerificationLog.verified_at.desc())
        .limit(6)
    ).all()

    posture_score = compute_security_posture_score(all_findings, latest_run)

    return {
        "metrics": {
            "security_score": posture_score,
            "total_endpoints": total_endpoints,
            "registered_security_tests": len(SECURITY_TEST_REGISTRY),
            "last_run_total_tests": latest_run.total_tests if latest_run else 0,
            "passed_tests": latest_run.passed_tests if latest_run else 0,
            "failed_tests": latest_run.failed_tests if latest_run else 0,
            "skipped_tests": latest_run.skipped_tests if latest_run else 0,
            "open_vulnerabilities": open_vulns,
            "critical_vulnerabilities": critical_vulns,
            "total_vulnerabilities": total_findings,
            "verified_remediations": verified_vulns,
            "remediation_progress_pct": remediation_progress_pct,
            "security_events_total": int(total_events),
        },
        "severity_distribution": severity_chart,
        "test_results_by_category": category_results,
        "recent_findings": [_serialize_finding(f, db) for f in all_findings[:6]],
        "recent_events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.severity,
                "source_ip": e.source_ip,
                "endpoint": e.endpoint,
                "http_method": e.http_method,
                "description": e.description,
                "detection_rule_id": e.detection_rule_id,
                "created_at": e.created_at,
            }
            for e in recent_events
        ],
        "remediation_activity": [
            {
                "id": v.id,
                "finding_id": v.finding_id,
                "verification_type": v.verification_type,
                "test_id_executed": v.test_id_executed,
                "previous_status": v.previous_status,
                "new_status": v.new_status,
                "test_execution_status": v.test_execution_status,
                "evidence_summary": v.evidence_summary,
                "verified_at": v.verified_at,
            }
            for v in recent_verifications
        ],
    }


# ---------------------------------------------------------------------------
# 2. API Security Testing Engine Endpoints
# ---------------------------------------------------------------------------


@router.get("/security/tests/registry", response_model=list[TestCaseDescriptor])
def list_registered_tests(
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[TestCaseDescriptor]:
    latest_run = db.scalar(
        select(SecurityTestRun).order_by(SecurityTestRun.started_at.desc()).limit(1)
    )
    latest_by_test_id: dict[str, SecurityTestResult] = {}
    if latest_run:
        rows = db.scalars(
            select(SecurityTestResult).where(SecurityTestResult.test_run_id == latest_run.id)
        ).all()
        latest_by_test_id = {r.test_id: r for r in rows}

    descriptors: list[TestCaseDescriptor] = []
    for t in SECURITY_TEST_REGISTRY:
        prev = latest_by_test_id.get(t.test_id)
        descriptors.append(
            TestCaseDescriptor(
                test_id=t.test_id,
                category=t.category.value,
                title=t.title,
                description=t.description,
                target_endpoint=t.target_endpoint,
                http_method=t.http_method,
                methodology=t.methodology,
                severity=t.severity.value,
                owasp_category=t.owasp_category,
                cwe_id=t.cwe_id,
                remediation_guidance=t.remediation_guidance,
                targets_training_fixture=t.targets_training_fixture,
                last_status=prev.status if prev else None,
                last_executed_at=prev.executed_at if prev else None,
            )
        )
    return descriptors


@router.post("/security/tests/run", response_model=TestRunResponse)
async def run_security_tests(
    payload: RunTestsRequest,
    request: Request,
    current_user: User = Depends(
        require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)
    ),
    db: Session = Depends(get_db),
) -> TestRunResponse:
    cat_values = [c.value for c in payload.categories] if payload.categories else None
    run = await execute_security_test_suite(
        db,
        fastapi_app=request.app,
        initiated_by=current_user,
        categories=cat_values,
        test_ids=payload.test_ids,
        target_base_url=payload.target_base_url,
        external_scope_authorized=payload.external_scope_authorized,
        include_training_fixture_tests=payload.include_training_fixture_tests,
    )
    return _serialize_test_run(run, db)


@router.get("/security/tests/runs", response_model=list[TestRunResponse])
def list_test_runs(
    limit: int = Query(default=10, ge=1, le=50),
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[TestRunResponse]:
    runs = db.scalars(
        select(SecurityTestRun).order_by(SecurityTestRun.started_at.desc()).limit(limit)
    ).all()
    return [_serialize_test_run(r, db) for r in runs]


@router.get("/security/zap/status")
async def get_zap_status(
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return await probe_owasp_zap_integration()


# ---------------------------------------------------------------------------
# 3. Vulnerability Management & Remediation Verification Endpoints
# ---------------------------------------------------------------------------


@router.get("/vulnerabilities")
def list_vulnerabilities(
    severity: str | None = Query(default=None),
    category: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    endpoint: str | None = Query(default=None),
    discovered_after: datetime | None = Query(default=None),
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(VulnerabilityFinding)
    if severity:
        stmt = stmt.where(VulnerabilityFinding.severity == severity)
    if category:
        stmt = stmt.where(VulnerabilityFinding.category == category)
    if status_filter:
        stmt = stmt.where(VulnerabilityFinding.status == status_filter)
    if endpoint:
        stmt = stmt.where(VulnerabilityFinding.affected_endpoint.ilike(f"%{endpoint.strip()}%"))
    if discovered_after:
        stmt = stmt.where(VulnerabilityFinding.discovered_at >= discovered_after)

    rows = db.scalars(stmt.order_by(VulnerabilityFinding.discovered_at.desc())).all()
    return [_serialize_finding(r, db) for r in rows]


@router.post("/vulnerabilities", status_code=status.HTTP_201_CREATED)
def create_vulnerability(
    payload: FindingCreateRequest,
    _user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    finding = create_manual_finding(db, payload, settings.self_target_base_url)
    return _serialize_finding(finding, db)


@router.get("/vulnerabilities/{finding_id}")
def get_vulnerability_detail(
    finding_id: str,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    finding = db.get(VulnerabilityFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    logs = db.scalars(
        select(RemediationVerificationLog)
        .where(RemediationVerificationLog.finding_id == finding.id)
        .order_by(RemediationVerificationLog.verified_at.desc())
    ).all()
    tasks = db.scalars(
        select(RemediationTask)
        .where(RemediationTask.finding_id == finding.id)
        .order_by(RemediationTask.created_at.desc())
    ).all()

    data = _serialize_finding(finding, db)
    data["verification_history"] = [
        {
            "id": log.id,
            "verification_type": log.verification_type,
            "test_id_executed": log.test_id_executed,
            "previous_status": log.previous_status,
            "new_status": log.new_status,
            "test_execution_status": log.test_execution_status,
            "evidence_summary": log.evidence_summary,
            "notes": log.notes,
            "verified_at": log.verified_at,
        }
        for log in logs
    ]
    data["remediation_tasks"] = [
        {
            "id": t.id,
            "finding_id": t.finding_id,
            "title": t.title,
            "assignee_user_id": t.assignee_user_id,
            "notes": t.notes,
            "status": t.status,
            "due_date": t.due_date,
            "created_at": t.created_at,
        }
        for t in tasks
    ]
    return data


@router.patch("/vulnerabilities/{finding_id}")
def update_vulnerability(
    finding_id: str,
    payload: FindingUpdateRequest,
    current_user: User = Depends(
        require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST, UserRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    finding = db.get(VulnerabilityFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    updated = update_finding_manual_workflow(
        db,
        finding=finding,
        payload=payload,
        actor=current_user,
    )
    return _serialize_finding(updated, db)


@router.post("/vulnerabilities/{finding_id}/retest")
async def retest_vulnerability(
    finding_id: str,
    request: Request,
    payload: RetestFindingRequest | None = None,
    current_user: User = Depends(
        require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    finding = db.get(VulnerabilityFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    updated_finding, log_entry = await retest_and_verify_finding(
        db,
        fastapi_app=request.app,
        finding=finding,
        initiated_by=current_user,
        notes=payload.notes if payload else None,
    )
    return {
        "finding": _serialize_finding(updated_finding, db),
        "verification_log": {
            "id": log_entry.id,
            "verification_type": log_entry.verification_type,
            "test_id_executed": log_entry.test_id_executed,
            "previous_status": log_entry.previous_status,
            "new_status": log_entry.new_status,
            "test_execution_status": log_entry.test_execution_status,
            "evidence_summary": log_entry.evidence_summary,
            "verified_at": log_entry.verified_at,
        },
    }


@router.get("/remediation/overview")
def get_remediation_overview(
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    tasks = db.scalars(select(RemediationTask).order_by(RemediationTask.created_at.desc())).all()
    logs = db.scalars(
        select(RemediationVerificationLog)
        .order_by(RemediationVerificationLog.verified_at.desc())
        .limit(50)
    ).all()

    serialized_tasks: list[dict[str, Any]] = []
    for t in tasks:
        f = db.get(VulnerabilityFinding, t.finding_id)
        assignee = db.get(User, t.assignee_user_id) if t.assignee_user_id else None
        serialized_tasks.append(
            {
                "id": t.id,
                "finding_id": t.finding_id,
                "finding_code": f.finding_code if f else "UNKNOWN",
                "finding_severity": f.severity if f else "Medium",
                "finding_status": f.status if f else "Open",
                "is_technically_verified": f.is_technically_verified if f else False,
                "source_test_id": f.source_test_id if f else None,
                "title": t.title,
                "assignee_user_id": t.assignee_user_id,
                "assignee_username": assignee.username if assignee else None,
                "notes": t.notes,
                "status": t.status,
                "due_date": t.due_date,
                "created_at": t.created_at,
                "updated_at": t.updated_at,
            }
        )

    serialized_logs: list[dict[str, Any]] = []
    for log in logs:
        f = db.get(VulnerabilityFinding, log.finding_id)
        serialized_logs.append(
            {
                "id": log.id,
                "finding_id": log.finding_id,
                "finding_code": f.finding_code if f else "UNKNOWN",
                "verification_type": log.verification_type,
                "test_id_executed": log.test_id_executed,
                "previous_status": log.previous_status,
                "new_status": log.new_status,
                "test_execution_status": log.test_execution_status,
                "evidence_summary": log.evidence_summary,
                "notes": log.notes,
                "verified_at": log.verified_at,
            }
        )

    return {"tasks": serialized_tasks, "verification_history": serialized_logs}


@router.post("/remediation/tasks", status_code=status.HTTP_201_CREATED)
def create_remediation_task(
    payload: RemediationTaskCreateRequest,
    _user: User = Depends(require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    finding = db.get(VulnerabilityFinding, payload.finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    task = RemediationTask(
        finding_id=finding.id,
        title=payload.title.strip(),
        assignee_user_id=payload.assignee_user_id,
        notes=payload.notes.strip(),
        status="Pending",
        due_date=payload.due_date,
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    return {
        "id": task.id,
        "finding_id": task.finding_id,
        "title": task.title,
        "status": task.status,
        "created_at": task.created_at,
    }


@router.patch("/remediation/tasks/{task_id}")
def update_remediation_task(
    task_id: str,
    payload: RemediationTaskUpdateRequest,
    current_user: User = Depends(
        require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST, UserRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    task = db.get(RemediationTask, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found.")
    if payload.status == "Verified" and current_user.role == UserRole.DEVELOPER.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Developers cannot manually mark remediation tasks Verified.",
        )
    task.status = payload.status
    if payload.notes is not None:
        task.notes = payload.notes.strip()
    if payload.assignee_user_id is not None:
        task.assignee_user_id = payload.assignee_user_id or None
    db.commit()
    db.refresh(task)
    return {
        "id": task.id,
        "status": task.status,
        "notes": task.notes,
        "assignee_user_id": task.assignee_user_id,
    }


# ---------------------------------------------------------------------------
# 4. Security Event Monitoring Endpoints (Module E)
# ---------------------------------------------------------------------------


@router.get("/security/events")
def list_security_events(
    severity: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=100, ge=1, le=500),
    _user: User = Depends(
        require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST, UserRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(SecurityEvent)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    if search:
        pat = f"%{search.strip()}%"
        stmt = stmt.where(
            SecurityEvent.description.ilike(pat) | SecurityEvent.endpoint.ilike(pat)
        )

    events = db.scalars(stmt.order_by(SecurityEvent.created_at.desc()).limit(limit)).all()
    aggregations = get_event_aggregations(db)

    return {
        "aggregations": aggregations,
        "events": [
            {
                "id": e.id,
                "event_type": e.event_type,
                "severity": e.severity,
                "source_ip": e.source_ip,
                "user_id": e.user_id,
                "endpoint": e.endpoint,
                "http_method": e.http_method,
                "description": e.description,
                "detection_rule_id": e.detection_rule_id,
                "metadata": json.loads(e.metadata_json or "{}"),
                "created_at": e.created_at,
            }
            for e in events
        ],
    }


# ---------------------------------------------------------------------------
# 5. Security PDF Reporting Endpoints (Module H)
# ---------------------------------------------------------------------------


@router.get("/reports/history")
def list_generated_reports(
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(SecurityReportRecord).order_by(SecurityReportRecord.created_at.desc()).limit(25)
    ).all()
    return [
        {
            "id": r.id,
            "title": r.title,
            "overall_score": r.overall_score,
            "total_findings": r.total_findings,
            "critical_count": r.critical_count,
            "high_count": r.high_count,
            "scope_target": r.scope_target,
            "includes_non_automated_findings": r.includes_non_automated_findings,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.post("/reports/generate/pdf")
def generate_and_download_pdf_report(
    payload: GenerateReportRequest,
    current_user: User = Depends(
        require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST)
    ),
    db: Session = Depends(get_db),
) -> Response:
    pdf_bytes, record = generate_security_pdf_report(
        db,
        generated_by=current_user,
        title=payload.title,
        include_informational=payload.include_informational,
    )
    filename = f"SentinelAPI-Security-Report-{record.id[:8]}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Report-ID": record.id,
        },
    )
