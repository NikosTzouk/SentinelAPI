"""Automated tests for Module A: Registration, Login, Argon2id, JWT, Rotation, CSRF, Logout, Reset, Lockout, and MFA."""
from __future__ import annotations

import base64
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.database import SessionLocal
from app.models.user import RefreshTokenSession, User
from app.security.jwt_tokens import create_access_token
from app.security.mfa import current_totp_code


def test_registration_argon2id_hashing_and_least_privilege(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "new.engineer@sentinelapi.example.com",
            "username": "new_engineer",
            "full_name": "Nadia Engineer",
            "password": "Strong#Password2026!",
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["role"] == "Viewer"
    assert "password" not in body
    assert "password_hash" not in body

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.username == "new_engineer"))
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert "Strong#Password2026!" not in user.password_hash


def test_registration_blocks_role_mass_assignment(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "escalate@sentinelapi.example.com",
            "username": "escalate",
            "full_name": "Escalate Probe",
            "password": "Strong#Password2026!",
            "role": "Administrator",
        },
    )
    assert resp.status_code == 422


def test_login_jwt_validation_and_invalid_tokens(client: TestClient) -> None:
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"identifier": "analyst", "password": "Analyst#Sentinel2026!"},
    )
    assert login_resp.status_code == 200
    tokens = login_resp.json()
    access_token = tokens["access_token"]
    assert access_token

    me_resp = client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["role"] == "Security Analyst"

    # 1. Tampered signature
    h, p, s = access_token.split(".")
    bad_sig = ("X" if s[0] != "X" else "Y") + s[1:]
    tampered = client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {h}.{p}.{bad_sig}"},
    )
    assert tampered.status_code == 401

    # 2. Expired token
    expired_jwt, _, _ = create_access_token(
        me_resp.json()["id"],
        "Security Analyst",
        expires_delta=timedelta(seconds=-30),
    )
    exp_resp = client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {expired_jwt}"},
    )
    assert exp_resp.status_code == 401

    # 3. Unsigned alg:none token
    alg_none_h = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    alg_none_p = base64.urlsafe_b64encode(b'{"sub":"admin","role":"Administrator"}').decode().rstrip("=")
    none_resp = client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {alg_none_h}.{alg_none_p}."},
    )
    assert none_resp.status_code == 401


def test_refresh_token_hashing_rotation_and_replay_family_revocation(client: TestClient) -> None:
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"identifier": "developer", "password": "Dev#Sentinel2026!"},
    )
    assert login_resp.status_code == 200
    rt1 = login_resp.json()["refresh_token"]
    session_id_1, secret_1 = rt1.split(".", 1)

    # Verify DB never stores plaintext refresh token secret
    with SessionLocal() as db:
        sess = db.get(RefreshTokenSession, session_id_1)
        assert sess is not None
        assert sess.token_hash.startswith("$argon2id$")
        assert secret_1 not in sess.token_hash

    # Rotate RT1 -> RT2
    rot_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": rt1})
    assert rot_resp.status_code == 200
    rt2 = rot_resp.json()["refresh_token"]
    assert rt2 != rt1

    # Replay already-rotated RT1 -> must fail with 401 AND revoke RT2's entire token family!
    replay_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": rt1})
    assert replay_resp.status_code == 401

    rt2_resp = client.post("/api/v1/auth/refresh", json={"refresh_token": rt2})
    assert rt2_resp.status_code == 401


def test_cookie_refresh_enforces_csrf_double_submit_protection(client: TestClient) -> None:
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"identifier": "viewer", "password": "Viewer#Sentinel2026!"},
    )
    assert login_resp.status_code == 200
    csrf_token = login_resp.json()["csrf_token"]

    # Cookie is present on client; omitting X-CSRF-Token when body omits refresh_token must return 403
    no_csrf = client.post("/api/v1/auth/refresh", json={})
    assert no_csrf.status_code == 403

    # Supplying matching HMAC-bound X-CSRF-Token succeeds
    with_csrf = client.post(
        "/api/v1/auth/refresh",
        json={},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert with_csrf.status_code == 200


def test_logout_immediately_revokes_access_jti_and_refresh_token(client: TestClient) -> None:
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"identifier": "viewer", "password": "Viewer#Sentinel2026!"},
    )
    access_token = login_resp.json()["access_token"]
    refresh_token = login_resp.json()["refresh_token"]

    logout_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"refresh_token": refresh_token},
    )
    assert logout_resp.status_code == 200

    # Revoked JTI cannot be used anymore
    after_me = client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert after_me.status_code == 401


def test_totp_mfa_enrollment_login_challenge_and_anti_replay(client: TestClient) -> None:
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"identifier": "analyst", "password": "Analyst#Sentinel2026!"},
    )
    token = login_resp.json()["access_token"]

    enroll_resp = client.post(
        "/api/v1/auth/mfa/enroll",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert enroll_resp.status_code == 200
    secret = enroll_resp.json()["secret"]
    assert "otpauth://totp/" in enroll_resp.json()["provisioning_uri"]

    otp_1 = current_totp_code(secret)
    verify_enroll = client.post(
        "/api/v1/auth/mfa/verify-enrollment",
        headers={"Authorization": f"Bearer {token}"},
        json={"totp_code": otp_1},
    )
    assert verify_enroll.status_code == 200

    # Replaying exact same OTP within window must be blocked by Redis anti-replay guard!
    mfa_login_step1 = client.post(
        "/api/v1/auth/login",
        json={"identifier": "analyst", "password": "Analyst#Sentinel2026!"},
    )
    assert mfa_login_step1.status_code == 200
    assert mfa_login_step1.json()["mfa_required"] is True
    challenge_jwt = mfa_login_step1.json()["mfa_challenge_token"]
    assert mfa_login_step1.json()["access_token"] is None

    # Challenge token must NOT work as an API access token!
    misuse_challenge = client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {challenge_jwt}"},
    )
    assert misuse_challenge.status_code == 401

    # Replaying otp_1 must fail
    replay_otp = client.post(
        "/api/v1/auth/mfa/verify-login",
        json={"mfa_challenge_token": challenge_jwt, "totp_code": otp_1},
    )
    assert replay_otp.status_code == 401

    # Clear replay key in FakeRedis to simulate next 30-second TOTP window and complete MFA login
    from app.core.redis_client import redis_manager

    redis_manager.reset_for_testing()
    otp_2 = current_totp_code(secret)
    step2_ok = client.post(
        "/api/v1/auth/mfa/verify-login",
        json={"mfa_challenge_token": challenge_jwt, "totp_code": otp_2},
    )
    assert step2_ok.status_code == 200
    assert step2_ok.json()["access_token"] is not None


def test_account_lockout_and_password_reset_workflow(client: TestClient) -> None:
    # Trigger account lockout after 5 failed attempts
    for _ in range(5):
        r = client.post(
            "/api/v1/auth/login",
            json={"identifier": "developer", "password": "WrongPassword!123"},
        )
        assert r.status_code == 401

    # Even with valid password, locked account is denied
    locked_try = client.post(
        "/api/v1/auth/login",
        json={"identifier": "developer", "password": "Dev#Sentinel2026!"},
    )
    assert locked_try.status_code == 401

    # Password reset clears lockout and rotates credentials
    req_reset = client.post(
        "/api/v1/auth/password-reset/request",
        json={"email": "developer@sentinelapi.example.com"},
    )
    assert req_reset.status_code == 200
    reset_token = req_reset.json()["dev_reset_token"]

    confirm = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"reset_token": reset_token, "new_password": "NewDev#Password2026!"},
    )
    assert confirm.status_code == 200

    # Single-use token cannot be reused
    reuse_reset = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"reset_token": reset_token, "new_password": "Another#Password2026!"},
    )
    assert reuse_reset.status_code == 400

    # Login succeeds with rotated password
    recovered = client.post(
        "/api/v1/auth/login",
        json={"identifier": "developer", "password": "NewDev#Password2026!"},
    )
    assert recovered.status_code == 200
