"""Integration tests for Modules C, D, E, G, H: Testing Engine, Remediation Verification, Event Detection, and PDF Reports."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.utils.sanitizer import calculate_cvss_v31_base_score


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"identifier": username, "password": password})
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


def test_official_cvss_v31_specification_calculator() -> None:
    # Known FIRST.org CVSS v3.1 reference vectors
    assert calculate_cvss_v31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert calculate_cvss_v31_base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N") == 6.5
    assert calculate_cvss_v31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    with pytest.raises(ValueError):
        calculate_cvss_v31_base_score("ESTIMATED:7.5")


def test_full_security_test_engine_execution_and_scope_validation(client: TestClient) -> None:
    analyst_tok = _login(client, "analyst", "Analyst#Sentinel2026!")

    # Unauthorized external target must be blocked (403)
    blocked_ext = client.post(
        "/api/v1/security/tests/run",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"target_base_url": "https://example.com"},
    )
    assert blocked_ext.status_code == 403

    # Cloud metadata SSRF target must be blocked (400)
    blocked_meta = client.post(
        "/api/v1/security/tests/run",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"target_base_url": "http://169.254.169.254"},
    )
    assert blocked_meta.status_code == 400

    # Execute full test suite against default hardened SentinelAPI
    run_resp = client.post(
        "/api/v1/security/tests/run",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"include_training_fixture_tests": True},
    )
    assert run_resp.status_code == 200, run_resp.text
    summary = run_resp.json()
    assert summary["total_tests"] == 19
    assert summary["failed_tests"] == 0
    assert summary["error_tests"] == 0
    # 18 active controls PASS, 1 disabled training fixture SKIPPED by secure default
    assert summary["passed_tests"] == 18
    assert summary["skipped_tests"] == 1


def test_end_to_end_vulnerability_detection_remediation_and_automated_verification(
    client: TestClient,
) -> None:
    admin_tok = _login(client, "admin", "Admin#Sentinel2026!")
    analyst_tok = _login(client, "analyst", "Analyst#Sentinel2026!")
    dev_tok = _login(client, "developer", "Dev#Sentinel2026!")

    # 1. Confirm training fixture is disabled by default
    cur_cfg = client.get(
        "/api/v1/settings/security", headers={"Authorization": f"Bearer {admin_tok}"}
    ).json()
    assert cur_cfg["enable_training_fixtures"] is False

    # 2. Admin enables isolated local training fixture (unpatched BOLA state)
    cur_cfg["enable_training_fixtures"] = True
    cur_cfg["training_bola_patched"] = False
    upd = client.put(
        "/api/v1/settings/security",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json=cur_cfg,
    )
    assert upd.status_code == 200

    # 3. Analyst runs TRAIN-BOLA-001 -> detects real BOLA failure and auto-creates finding
    scan_resp = client.post(
        "/api/v1/security/tests/run",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"test_ids": ["TRAIN-BOLA-001"], "include_training_fixture_tests": True},
    )
    assert scan_resp.status_code == 200
    assert scan_resp.json()["failed_tests"] == 1
    assert scan_resp.json()["findings_generated"] == 1

    vulns = client.get(
        "/api/v1/vulnerabilities",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    ).json()
    assert len(vulns) == 1
    finding = vulns[0]
    finding_id = finding["id"]
    assert finding["status"] == "Open"
    assert finding["cvss_score"] == 6.5
    assert finding["is_technically_verified"] is False

    # 4. Guardrail: manual update to 'Verified' MUST be rejected!
    illegal_verify = client.patch(
        f"/api/v1/vulnerabilities/{finding_id}",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"status": "Verified"},
    )
    assert illegal_verify.status_code == 400

    # 5. Developer marks finding 'Fixed' BEFORE applying actual code/config patch
    dev_mark_fixed = client.patch(
        f"/api/v1/vulnerabilities/{finding_id}",
        headers={"Authorization": f"Bearer {dev_tok}"},
        json={"status": "Fixed", "notes": "Claimed fixed without patching ownership check."},
    )
    assert dev_mark_fixed.status_code == 200
    assert dev_mark_fixed.json()["is_technically_verified"] is False

    # 6. Analyst runs Automated Retest -> vulnerability persists -> status transitions to REOPENED!
    retest_fail = client.post(
        f"/api/v1/vulnerabilities/{finding_id}/retest",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"notes": "Initial verification attempt"},
    )
    assert retest_fail.status_code == 200
    assert retest_fail.json()["finding"]["status"] == "Reopened"
    assert retest_fail.json()["finding"]["is_technically_verified"] is False

    # 7. Apply real authorization enforcement patch on training fixture
    cur_cfg["training_bola_patched"] = True
    client.put(
        "/api/v1/settings/security",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json=cur_cfg,
    )

    # 8. Analyst runs Automated Retest -> HTTP 403 verified -> finding transitions to VERIFIED!
    retest_pass = client.post(
        f"/api/v1/vulnerabilities/{finding_id}/retest",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"notes": "Re-verifying after ownership guard enabled"},
    )
    assert retest_pass.status_code == 200
    assert retest_pass.json()["finding"]["status"] == "Verified"
    assert retest_pass.json()["finding"]["is_technically_verified"] is True

    # 9. Verify audit trail and PDF Report generation
    detail = client.get(
        f"/api/v1/vulnerabilities/{finding_id}",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    ).json()
    assert len(detail["verification_history"]) == 3  # 1 MANUAL_STATUS_CHANGE + 2 AUTOMATED_RETEST

    pdf_resp = client.post(
        "/api/v1/reports/generate/pdf",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"title": "Automated Integration Verification Assessment", "include_informational": True},
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")
    assert len(pdf_resp.content) > 1500
    # Ensure zero password/secret leaks inside generated PDF stream
    assert b"Analyst#Sentinel2026!" not in pdf_resp.content


def test_security_event_detection_rules_and_secret_redaction(client: TestClient) -> None:
    # Generate 4 invalid JWT requests from same IP -> triggers DET-JWT-003 DETECTION_ALERT
    for _ in range(4):
        r = client.get(
            "/api/v1/users/me",
            headers={"Authorization": "Bearer malformed.jwt.token"},
        )
        assert r.status_code == 401

    analyst_tok = _login(client, "analyst", "Analyst#Sentinel2026!")
    ev_resp = client.get(
        "/api/v1/security/events",
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert ev_resp.status_code == 200
    payload = ev_resp.json()
    assert payload["aggregations"]["active_alerts"] >= 1
    alerts = [e for e in payload["events"] if e["event_type"] == "DETECTION_ALERT"]
    assert any(a["detection_rule_id"] == "DET-JWT-003" for a in alerts)

    # Confirm zero raw tokens/passwords appear anywhere in serialized events
    raw_dump = ev_resp.text
    assert "Analyst#Sentinel2026!" not in raw_dump
    assert analyst_tok not in raw_dump
