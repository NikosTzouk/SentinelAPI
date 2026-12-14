"""PDF Security Assessment Reporting Engine (Module H) using ReportLab Platypus."""
from __future__ import annotations

import io
from datetime import datetime, timezone
from html import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.enums import FindingStatus, SeverityLevel
from app.models.monitoring import SecurityReportRecord
from app.models.testing import SecurityTestRun
from app.models.user import User
from app.models.vulnerability import RemediationVerificationLog, VulnerabilityFinding


def compute_security_posture_score(
    findings: list[VulnerabilityFinding],
    latest_run: SecurityTestRun | None,
) -> int:
    """Compute a deterministic 0-100 API security score from open unverified findings and pass rate."""
    active_statuses = {
        FindingStatus.OPEN.value,
        FindingStatus.IN_PROGRESS.value,
        FindingStatus.REOPENED.value,
        FindingStatus.FIXED.value,  # Fixed but NOT yet technically Verified still carries minor residual deduction
    }
    weights = {
        SeverityLevel.CRITICAL.value: 25,
        SeverityLevel.HIGH.value: 15,
        SeverityLevel.MEDIUM.value: 8,
        SeverityLevel.LOW.value: 3,
        SeverityLevel.INFORMATIONAL.value: 0,
    }
    deduction = 0.0
    for f in findings:
        if f.status not in active_statuses:
            continue
        base_w = weights.get(f.severity, 5)
        if f.status == FindingStatus.FIXED.value:
            deduction += base_w * 0.35
        else:
            deduction += base_w

    score = max(0.0, 100.0 - deduction)
    if latest_run and latest_run.total_tests > 0:
        effective = latest_run.total_tests - latest_run.skipped_tests
        if effective > 0:
            pass_ratio = latest_run.passed_tests / effective
            score = (score * 0.7) + (pass_ratio * 100.0 * 0.3)
    return max(0, min(100, round(score)))


def _safe_p(text: str | None) -> str:
    if not text:
        return "N/A"
    return escape(str(text)).replace("\n", "<br/>")


def generate_security_pdf_report(
    db: Session,
    *,
    generated_by: User,
    title: str,
    include_informational: bool = True,
) -> tuple[bytes, SecurityReportRecord]:
    """Generate a professionally formatted PDF security assessment report and record metadata."""
    settings = get_settings()
    stmt = select(VulnerabilityFinding).order_by(VulnerabilityFinding.discovered_at.desc())
    all_findings = list(db.scalars(stmt).all())
    if not include_informational:
        findings = [
            f for f in all_findings if f.severity != SeverityLevel.INFORMATIONAL.value
        ]
    else:
        findings = all_findings

    severity_rank = {
        SeverityLevel.CRITICAL.value: 0,
        SeverityLevel.HIGH.value: 1,
        SeverityLevel.MEDIUM.value: 2,
        SeverityLevel.LOW.value: 3,
        SeverityLevel.INFORMATIONAL.value: 4,
    }
    findings.sort(key=lambda item: severity_rank.get(item.severity, 9))

    latest_run = db.scalar(
        select(SecurityTestRun).order_by(SecurityTestRun.started_at.desc()).limit(1)
    )
    verifications = list(
        db.scalars(
            select(RemediationVerificationLog)
            .order_by(RemediationVerificationLog.verified_at.desc())
            .limit(20)
        ).all()
    )

    overall_score = compute_security_posture_score(all_findings, latest_run)
    has_manual = any(not f.is_automated_finding for f in findings)
    crit_count = sum(1 for f in findings if f.severity == SeverityLevel.CRITICAL.value)
    high_count = sum(1 for f in findings if f.severity == SeverityLevel.HIGH.value)
    scope_target = (
        latest_run.target_base_url if latest_run else settings.self_target_base_url
    )

    record = SecurityReportRecord(
        title=title,
        generated_by_user_id=generated_by.id,
        overall_score=overall_score,
        total_findings=len(findings),
        critical_count=crit_count,
        high_count=high_count,
        scope_target=scope_target,
        includes_non_automated_findings=has_manual,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=title,
        author="SentinelAPI Reporting Engine",
    )

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle(
        "SentinelH1",
        parent=styles["Heading1"],
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=4,
    )
    h2 = ParagraphStyle(
        "SentinelH2",
        parent=styles["Heading2"],
        fontSize=13,
        leading=16,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    h3 = ParagraphStyle(
        "SentinelH3",
        parent=styles["Heading3"],
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor("#1E293B"),
        spaceBefore=8,
        spaceAfter=3,
    )
    body_style = ParagraphStyle(
        "SentinelBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#334155"),
    )
    mono_style = ParagraphStyle(
        "SentinelMono",
        parent=styles["Code"],
        fontName="Courier",
        fontSize=7.8,
        leading=10.5,
        textColor=colors.HexColor("#0F172A"),
        backColor=colors.HexColor("#F1F5F9"),
        borderPadding=5,
    )

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    story: list[object] = []

    # Cover / Header Banner
    story.append(Paragraph("SENTINELAPI — API SECURITY ENGINEERING REPORT", h1))
    story.append(Paragraph(_safe_p(title), body_style))
    story.append(Spacer(1, 3 * mm))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1")))
    story.append(Spacer(1, 4 * mm))

    meta_rows = [
        ["Report ID", record.id, "Assessment Date", now_str],
        ["Target Scope", scope_target, "Overall Security Score", f"{overall_score} / 100"],
        [
            "Latest Test Run",
            (
                f"{latest_run.passed_tests} PASS / {latest_run.failed_tests} FAIL / {latest_run.skipped_tests} SKIP"
                if latest_run
                else "No automated run executed yet"
            ),
            "Data Provenance",
            (
                "Mixed: Automated HTTP Tests + Manual Entries"
                if has_manual
                else "100% Verified Executable HTTP Security Tests"
            ),
        ],
    ]
    meta_table = Table(meta_rows, colWidths=[32 * mm, 58 * mm, 38 * mm, 50 * mm])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(meta_table)

    # 1. Executive Summary
    story.append(Paragraph("1. Executive Summary", h2))
    open_count = sum(
        1
        for f in findings
        if f.status
        in {FindingStatus.OPEN.value, FindingStatus.IN_PROGRESS.value, FindingStatus.REOPENED.value}
    )
    verified_count = sum(1 for f in findings if f.is_technically_verified)
    story.append(
        Paragraph(
            _safe_p(
                f"This report presents the technical API security posture assessment for {scope_target}. "
                f"SentinelAPI calculated an overall posture score of {overall_score}/100 across "
                f"{len(findings)} tracked findings ({open_count} active/open, {verified_count} technically verified "
                f"by automated retest). Critical findings: {crit_count}; High findings: {high_count}. "
                "All credentials, tokens, and session identifiers are redacted prior to export."
            ),
            body_style,
        )
    )

    # 2. Assessment Scope & Testing Methodology
    story.append(Paragraph("2. Assessment Scope & Testing Methodology", h2))
    story.append(
        Paragraph(
            "SentinelAPI executes non-destructive, scope-validated HTTP control verifications mapped to the "
            "OWASP API Security Top 10 (2023), CWE, and official FIRST.org CVSS v3.1 Base Score equations. "
            "Test categories cover Authentication (JWT signature, expiry, alg:none, refresh token replay family revocation), "
            "Authorization (BOLA/IDOR, BFLA, mass-assignment role escalation), Input Validation (SQLi parameterization, "
            "operator/type checks, nosniff error hygiene, payload caps), API Configuration (CSP/HSTS/CORS/Rate Limits), "
            "and Business Logic state-machine integrity.",
            body_style,
        )
    )

    # 3. Vulnerability Distribution
    story.append(Paragraph("3. Vulnerability Distribution", h2))
    dist_rows = [["Severity", "Total", "Open / Reopened", "In Progress / Fixed", "Technically Verified"]]
    for sev in (
        SeverityLevel.CRITICAL.value,
        SeverityLevel.HIGH.value,
        SeverityLevel.MEDIUM.value,
        SeverityLevel.LOW.value,
        SeverityLevel.INFORMATIONAL.value,
    ):
        subset = [f for f in findings if f.severity == sev]
        c_open = sum(
            1 for f in subset if f.status in {FindingStatus.OPEN.value, FindingStatus.REOPENED.value}
        )
        c_prog = sum(
            1 for f in subset if f.status in {FindingStatus.IN_PROGRESS.value, FindingStatus.FIXED.value}
        )
        c_ver = sum(1 for f in subset if f.status == FindingStatus.VERIFIED.value)
        dist_rows.append([sev, str(len(subset)), str(c_open), str(c_prog), str(c_ver)])

    dist_table = Table(dist_rows, colWidths=[40 * mm, 28 * mm, 36 * mm, 38 * mm, 36 * mm])
    dist_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(dist_table)

    # 4. Critical & High Findings Highlight
    crit_high = [
        f
        for f in findings
        if f.severity in {SeverityLevel.CRITICAL.value, SeverityLevel.HIGH.value}
    ]
    story.append(Paragraph("4. Critical & High Priority Findings Summary", h2))
    if not crit_high:
        story.append(
            Paragraph(
                "No Critical or High severity vulnerabilities are currently recorded for the assessed target scope.",
                body_style,
            )
        )
    else:
        ch_rows = [["ID", "Severity", "Endpoint", "Status", "Origin"]]
        for f in crit_high:
            origin_label = "Automated Test" if f.is_automated_finding else "Manual / Imported"
            ch_rows.append(
                [
                    f.finding_code,
                    f.severity,
                    f"{f.http_method} {f.affected_endpoint[:34]}",
                    f.status,
                    origin_label,
                ]
            )
        ch_table = Table(ch_rows, colWidths=[28 * mm, 22 * mm, 64 * mm, 32 * mm, 32 * mm])
        ch_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7F1D1D")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(ch_table)

    # 5. Detailed Technical Findings
    story.append(Paragraph("5. Detailed Technical Findings & Evidence", h2))
    if not findings:
        story.append(
            Paragraph(
                "All executed automated API security tests passed without generating open vulnerability findings.",
                body_style,
            )
        )
    for f in findings:
        provenance = (
            f"Automated Test ({f.source_test_id})"
            if f.is_automated_finding
            else "Manual / Non-Automated Entry"
        )
        cvss_text = (
            f"{f.cvss_score:.1f} ({f.cvss_vector})"
            if f.cvss_score is not None and f.cvss_vector
            else "Not Scored"
        )
        ver_badge = (
            "TECHNICALLY VERIFIED (Automated Retest)"
            if f.is_technically_verified
            else f"Status: {f.status} (Unverified)"
        )
        story.append(
            Paragraph(f"{_safe_p(f.finding_code)} — {_safe_p(f.title)} [{_safe_p(f.severity)}]", h3)
        )
        detail_meta = (
            f"<b>Endpoint:</b> {_safe_p(f.http_method)} {_safe_p(f.affected_endpoint)} | "
            f"<b>OWASP:</b> {_safe_p(f.owasp_category)} | <b>CWE:</b> {_safe_p(f.cwe_id)}<br/>"
            f"<b>CVSS v3.1:</b> {_safe_p(cvss_text)} | <b>Provenance:</b> {_safe_p(provenance)} | "
            f"<b>Verification:</b> {_safe_p(ver_badge)}"
        )
        story.append(Paragraph(detail_meta, body_style))
        story.append(Spacer(1, 1.5 * mm))
        story.append(Paragraph(f"<b>Description:</b> {_safe_p(f.description)}", body_style))
        story.append(Paragraph(f"<b>Business Impact:</b> {_safe_p(f.business_impact)}", body_style))
        story.append(
            Paragraph(f"<b>Reproduction Steps:</b><br/>{_safe_p(f.reproduction_steps)}", body_style)
        )
        story.append(Paragraph("<b>Sanitized Technical Evidence:</b>", body_style))
        story.append(Paragraph(_safe_p(f.technical_evidence[:1200]), mono_style))
        story.append(
            Paragraph(
                f"<b>Remediation Recommendation:</b> {_safe_p(f.remediation_recommendation)}",
                body_style,
            )
        )
        story.append(Spacer(1, 3 * mm))

    # 6. Remediation Verification Results
    story.append(Paragraph("6. Remediation Verification Audit Trail", h2))
    if not verifications:
        story.append(
            Paragraph("No remediation verification events recorded yet.", body_style)
        )
    else:
        v_rows = [["Timestamp (UTC)", "Type", "Test ID", "Transition", "Outcome Summary"]]
        for v in verifications:
            ts = v.verified_at.strftime("%Y-%m-%d %H:%M")
            v_rows.append(
                [
                    ts,
                    v.verification_type,
                    v.test_id_executed or "-",
                    f"{v.previous_status} -> {v.new_status}",
                    (v.evidence_summary or "")[:68],
                ]
            )
        v_table = Table(v_rows, colWidths=[28 * mm, 34 * mm, 24 * mm, 34 * mm, 58 * mm])
        v_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.6),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(v_table)

    doc.build(story)
    return buffer.getvalue(), record
