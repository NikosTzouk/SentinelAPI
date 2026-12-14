"""Automated tests for Module B, F & Section 6: RBAC across all 4 roles, BOLA/IDOR, BFLA, SQLi, Headers, Rate Limiting."""
from __future__ import annotations

from fastapi.testclient import TestClient


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"identifier": username, "password": password})
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


def test_rbac_role_boundaries_and_bfla_prevention(client: TestClient) -> None:
    admin_tok = _login(client, "admin", "Admin#Sentinel2026!")
    analyst_tok = _login(client, "analyst", "Analyst#Sentinel2026!")
    dev_tok = _login(client, "developer", "Dev#Sentinel2026!")
    viewer_tok = _login(client, "viewer", "Viewer#Sentinel2026!")

    # /admin/users allowed ONLY for Administrator
    assert (
        client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {admin_tok}"}).status_code
        == 200
    )
    for denied_tok in (analyst_tok, dev_tok, viewer_tok):
        r = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {denied_tok}"})
        assert r.status_code == 403

    # /security/events allowed for Admin, Analyst, Developer; denied for Viewer
    assert (
        client.get(
            "/api/v1/security/events", headers={"Authorization": f"Bearer {analyst_tok}"}
        ).status_code
        == 200
    )
    assert (
        client.get(
            "/api/v1/security/events", headers={"Authorization": f"Bearer {viewer_tok}"}
        ).status_code
        == 403
    )

    # Running security test suite allowed for Admin & Analyst; denied for Developer & Viewer
    for forbidden_runner in (dev_tok, viewer_tok):
        run_r = client.post(
            "/api/v1/security/tests/run",
            headers={"Authorization": f"Bearer {forbidden_runner}"},
            json={"test_ids": ["AUTH-001"]},
        )
        assert run_r.status_code == 403


def test_bola_idor_prevention_on_demohealth_patients_and_appointments(client: TestClient) -> None:
    dev_tok = _login(client, "developer", "Dev#Sentinel2026!")
    viewer_tok = _login(client, "viewer", "Viewer#Sentinel2026!")
    admin_tok = _login(client, "admin", "Admin#Sentinel2026!")

    dev_patients = client.get(
        "/api/v1/patients", headers={"Authorization": f"Bearer {dev_tok}"}
    ).json()
    assert len(dev_patients) >= 1
    dev_patient_id = dev_patients[0]["id"]

    # Viewer cannot read or update Developer's patient record by UUID (BOLA blocked)
    read_other = client.get(
        f"/api/v1/patients/{dev_patient_id}",
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert read_other.status_code == 403

    patch_other = client.patch(
        f"/api/v1/patients/{dev_patient_id}",
        headers={"Authorization": f"Bearer {viewer_tok}"},
        json={"clinical_notes": "Unauthorized tampering attempt"},
    )
    assert patch_other.status_code == 403

    # Viewer cannot create appointment referencing Developer's patient
    appt_other = client.post(
        "/api/v1/appointments",
        headers={"Authorization": f"Bearer {viewer_tok}"},
        json={
            "patient_id": dev_patient_id,
            "department": "Neurology",
            "scheduled_for": "2027-03-10T09:00:00Z",
            "reason": "Cross-user BOLA probe",
        },
    )
    assert appt_other.status_code == 403

    # Administrator has explicit oversight permission
    admin_read = client.get(
        f"/api/v1/patients/{dev_patient_id}",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert admin_read.status_code == 200


def test_sqli_resistance_security_headers_and_oversized_payload(client: TestClient) -> None:
    viewer_tok = _login(client, "viewer", "Viewer#Sentinel2026!")

    sqli_resp = client.get(
        "/api/v1/patients",
        params={"search": "' UNION SELECT id, password_hash FROM users --"},
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert sqli_resp.status_code == 200
    assert sqli_resp.json() == []

    # Verify security headers
    assert sqli_resp.headers["x-content-type-options"] == "nosniff"
    assert sqli_resp.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in sqli_resp.headers["content-security-policy"]
    assert "no-store" in sqli_resp.headers["cache-control"]

    # Oversized body (>256 KB) returns 413
    huge = "X" * 300_000
    oversized_resp = client.post(
        "/api/v1/patients",
        headers={"Authorization": f"Bearer {viewer_tok}", "Content-Type": "application/json"},
        content=huge.encode("utf-8"),
    )
    assert oversized_resp.status_code == 413


def test_redis_backed_rate_limiting_429_and_retry_after(client: TestClient) -> None:
    # Default auth endpoint limit is 10 requests/min per IP; 22 requests guarantees >10 in one bucket even across a minute boundary
    statuses: list[int] = []
    last_429 = None
    for _ in range(22):
        resp = client.post(
            "/api/v1/auth/login",
            json={"identifier": "nonexistent_probe_user", "password": "BadPassword123!"},
        )
        statuses.append(resp.status_code)
        if resp.status_code == 429:
            last_429 = resp

    assert 429 in statuses
    assert last_429 is not None
    assert "retry-after" in {k.lower() for k in last_429.headers.keys()}
    assert int(last_429.headers["Retry-After"]) >= 1
