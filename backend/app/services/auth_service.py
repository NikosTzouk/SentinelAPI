"""Authentication, MFA, Refresh Token Rotation, Password Reset, and Session Security Service."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, Request, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.enums import SecurityEventType, SeverityLevel, UserRole
from app.models.user import LoginAttempt, PasswordResetToken, RefreshTokenSession, User
from app.schemas.api_schemas import (
    AuthTokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.security.crypto import (
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    generate_csrf_token,
    generate_structured_token,
    hash_secret,
    split_structured_token,
    verify_csrf_token,
    verify_dummy_secret,
    verify_secret,
)
from app.security.jwt_tokens import (
    TokenValidationError,
    create_access_token,
    create_mfa_challenge_token,
    decode_and_validate_token,
    revoke_token_jti,
)
from app.security.mfa import build_provisioning_uri, generate_totp_secret, verify_totp_code
from app.security.rbac import get_client_ip
from app.services.config_service import get_runtime_security_settings
from app.services.event_service import record_security_event


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def register_new_user(db: Session, payload: UserRegisterRequest, request: Request) -> User:
    """Register a user with Argon2id password hash and least-privilege Viewer role."""
    existing = db.scalar(
        select(User).where(
            or_(
                User.email == payload.email.lower(),
                User.username == payload.username.lower(),
            )
        )
    )
    if existing is not None:
        # Generic conflict message avoids exposing whether email vs username collided
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with the provided identifier already exists.",
        )

    user = User(
        email=payload.email.lower().strip(),
        username=payload.username.lower().strip(),
        full_name=payload.full_name.strip(),
        password_hash=hash_secret(payload.password),
        role=UserRole.VIEWER.value,
        is_active=True,
        mfa_enabled=False,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    record_security_event(
        db,
        event_type="USER_REGISTERED",
        severity=SeverityLevel.INFORMATIONAL,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=get_client_ip(request),
        user_id=user.id,
        description=f"New account registered with default role '{user.role}'.",
        metadata={"username": user.username, "role": user.role},
    )
    return user


def _issue_session_tokens(
    db: Session,
    *,
    user: User,
    request: Request,
    response: Response,
    family_id: str | None = None,
) -> tuple[AuthTokenResponse, str]:
    """Create a rotating refresh token session, mint access JWT, and set secure cookies."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    session_id, composite_refresh, refresh_hash = generate_structured_token()
    effective_family = family_id or str(uuid.uuid4())
    expires_at = now + timedelta(days=settings.refresh_token_expire_days)

    rt_session = RefreshTokenSession(
        id=session_id,
        user_id=user.id,
        token_family_id=effective_family,
        token_hash=refresh_hash,
        is_revoked=False,
        ip_address=get_client_ip(request),
        user_agent=(request.headers.get("user-agent") or "")[:250],
        expires_at=expires_at,
        last_used_at=now,
    )
    db.add(rt_session)
    user.last_login_at = now
    db.commit()
    db.refresh(user)

    access_jwt, _jti, _access_exp = create_access_token(
        user_id=user.id,
        role=user.role,
        session_id=session_id,
    )
    csrf_token = generate_csrf_token(session_id)
    max_age = settings.refresh_token_expire_days * 86400

    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=composite_refresh,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,  # type: ignore[arg-type]
        path="/api/v1/auth",
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        max_age=max_age,
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,  # type: ignore[arg-type]
        path="/",
    )

    return (
        AuthTokenResponse(
            access_token=access_jwt,
            refresh_token=composite_refresh,
            csrf_token=csrf_token,
            token_type="bearer",  # nosec B106
            expires_in=settings.access_token_expire_minutes * 60,
            mfa_required=False,
            user=UserResponse.model_validate(user),
        ),
        session_id,
    )


def authenticate_user(
    db: Session,
    payload: UserLoginRequest,
    request: Request,
    response: Response,
) -> AuthTokenResponse:
    """Authenticate credentials with constant-time fallback, lockout enforcement, and TOTP MFA."""
    client_ip = get_client_ip(request)
    user_agent = (request.headers.get("user-agent") or "")[:250]
    ident = payload.identifier.lower().strip()
    rt_cfg = get_runtime_security_settings(db)
    now = datetime.now(timezone.utc)

    user = db.scalar(
        select(User).where(or_(User.email == ident, User.username == ident))
    )

    if user is None:
        verify_dummy_secret(payload.password)
        db.add(
            LoginAttempt(
                identifier=ident,
                user_id=None,
                ip_address=client_ip,
                user_agent=user_agent,
                succeeded=False,
                failure_reason="unknown_identifier",
            )
        )
        db.commit()
        record_security_event(
            db,
            event_type=SecurityEventType.AUTH_LOGIN_FAILURE,
            severity=SeverityLevel.LOW,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=client_ip,
            description="Authentication failed for supplied credentials.",
            metadata={"identifier_attempted": ident},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials.",
        )

    locked_until = _ensure_utc(user.locked_until)
    if not user.is_active or (locked_until is not None and locked_until > now):
        verify_dummy_secret(payload.password)
        db.add(
            LoginAttempt(
                identifier=ident,
                user_id=user.id,
                ip_address=client_ip,
                user_agent=user_agent,
                succeeded=False,
                failure_reason="account_locked_or_inactive",
            )
        )
        db.commit()
        record_security_event(
            db,
            event_type=SecurityEventType.AUTH_LOGIN_FAILURE,
            severity=SeverityLevel.MEDIUM,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=client_ip,
            user_id=user.id,
            description="Authentication rejected due to active account lockout or disabled state.",
            metadata={"locked": locked_until is not None and locked_until > now},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials or temporarily locked account.",
        )

    if not verify_secret(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        just_locked = False
        if user.failed_login_attempts >= rt_cfg.max_failed_login_attempts:
            user.locked_until = now + timedelta(minutes=rt_cfg.account_lockout_minutes)
            just_locked = True

        db.add(
            LoginAttempt(
                identifier=ident,
                user_id=user.id,
                ip_address=client_ip,
                user_agent=user_agent,
                succeeded=False,
                failure_reason="bad_password",
            )
        )
        db.commit()

        record_security_event(
            db,
            event_type=SecurityEventType.AUTH_LOGIN_FAILURE,
            severity=SeverityLevel.MEDIUM if user.failed_login_attempts >= 3 else SeverityLevel.LOW,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=client_ip,
            user_id=user.id,
            description="Failed password authentication attempt.",
            metadata={"failed_attempts": user.failed_login_attempts},
        )
        if just_locked:
            record_security_event(
                db,
                event_type=SecurityEventType.ACCOUNT_LOCKOUT,
                severity=SeverityLevel.HIGH,
                endpoint=request.url.path,
                http_method=request.method,
                source_ip=client_ip,
                user_id=user.id,
                description=(
                    f"Account '{user.username}' locked for {rt_cfg.account_lockout_minutes}m "
                    f"after {user.failed_login_attempts} consecutive failed logins."
                ),
                metadata={"lockout_minutes": rt_cfg.account_lockout_minutes},
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials.",
        )

    # Password verified — check MFA requirement
    if user.mfa_enabled and user.mfa_secret_encrypted:
        if payload.totp_code:
            totp_secret = decrypt_mfa_secret(user.mfa_secret_encrypted)
            if not verify_totp_code(user.id, totp_secret, payload.totp_code):
                record_security_event(
                    db,
                    event_type=SecurityEventType.MFA_FAILURE,
                    severity=SeverityLevel.MEDIUM,
                    endpoint=request.url.path,
                    http_method=request.method,
                    source_ip=client_ip,
                    user_id=user.id,
                    description="Invalid or replayed TOTP code during login.",
                )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid authentication credentials.",
                )
        else:
            challenge_jwt = create_mfa_challenge_token(user.id)
            return AuthTokenResponse(
                mfa_required=True,
                mfa_challenge_token=challenge_jwt,
            )

    user.failed_login_attempts = 0
    user.locked_until = None
    db.add(
        LoginAttempt(
            identifier=ident,
            user_id=user.id,
            ip_address=client_ip,
            user_agent=user_agent,
            succeeded=True,
            failure_reason=None,
        )
    )
    token_resp, session_id = _issue_session_tokens(
        db, user=user, request=request, response=response
    )
    record_security_event(
        db,
        event_type=SecurityEventType.AUTH_LOGIN_SUCCESS,
        severity=SeverityLevel.INFORMATIONAL,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=client_ip,
        user_id=user.id,
        description=f"User '{user.username}' authenticated successfully.",
        metadata={"session_id": session_id, "mfa_used": user.mfa_enabled},
    )
    return token_resp


def complete_mfa_challenge_login(
    db: Session,
    *,
    mfa_challenge_token: str,
    totp_code: str,
    request: Request,
    response: Response,
) -> AuthTokenResponse:
    """Verify second-factor TOTP challenge token + 6-digit OTP and issue session tokens."""
    client_ip = get_client_ip(request)
    try:
        payload = decode_and_validate_token(mfa_challenge_token, expected_type="mfa_challenge")
    except TokenValidationError as exc:
        record_security_event(
            db,
            event_type=SecurityEventType.AUTH_INVALID_TOKEN,
            severity=SeverityLevel.MEDIUM,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=client_ip,
            description=f"Invalid MFA challenge token ({exc.reason}).",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA challenge.",
        ) from exc

    user = db.get(User, str(payload["sub"]))
    if user is None or not user.is_active or not user.mfa_enabled or not user.mfa_secret_encrypted:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA challenge state.",
        )

    secret = decrypt_mfa_secret(user.mfa_secret_encrypted)
    if not verify_totp_code(user.id, secret, totp_code):
        record_security_event(
            db,
            event_type=SecurityEventType.MFA_FAILURE,
            severity=SeverityLevel.MEDIUM,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=client_ip,
            user_id=user.id,
            description="Failed TOTP MFA verification attempt.",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid verification code.",
        )

    # Single-use challenge: revoke challenge JTI immediately
    revoke_token_jti(str(payload["jti"]), int(payload["exp"]))
    user.failed_login_attempts = 0
    user.locked_until = None
    token_resp, session_id = _issue_session_tokens(
        db, user=user, request=request, response=response
    )
    record_security_event(
        db,
        event_type=SecurityEventType.AUTH_LOGIN_SUCCESS,
        severity=SeverityLevel.INFORMATIONAL,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=client_ip,
        user_id=user.id,
        description=f"User '{user.username}' completed TOTP MFA login.",
        metadata={"session_id": session_id, "mfa_used": True},
    )
    return token_resp


def rotate_refresh_session(
    db: Session,
    *,
    explicit_refresh_token: str | None,
    request: Request,
    response: Response,
) -> AuthTokenResponse:
    """Rotate refresh token, enforce CSRF when cookie-authenticated, and detect token reuse."""
    settings = get_settings()
    client_ip = get_client_ip(request)
    using_cookie = False
    raw_token = explicit_refresh_token

    if not raw_token:
        raw_token = request.cookies.get(settings.refresh_cookie_name)
        using_cookie = bool(raw_token)

    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token required.",
        )

    parts = split_structured_token(raw_token)
    if parts is None:
        record_security_event(
            db,
            event_type=SecurityEventType.AUTH_INVALID_TOKEN,
            severity=SeverityLevel.MEDIUM,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=client_ip,
            description="Malformed refresh token format rejected.",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token.",
        )

    session_id, secret_part = parts
    if using_cookie:
        csrf_header = request.headers.get("x-csrf-token")
        csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
        if not verify_csrf_token(session_id, csrf_header, csrf_cookie):
            record_security_event(
                db,
                event_type=SecurityEventType.SUSPICIOUS_REQUEST,
                severity=SeverityLevel.HIGH,
                endpoint=request.url.path,
                http_method=request.method,
                source_ip=client_ip,
                description="CSRF validation failed on cookie-authenticated refresh endpoint.",
                metadata={"reason": "csrf_mismatch"},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF token validation failed.",
            )

    rt_session = db.get(RefreshTokenSession, session_id)
    if rt_session is None or not verify_secret(secret_part, rt_session.token_hash):
        record_security_event(
            db,
            event_type=SecurityEventType.AUTH_INVALID_TOKEN,
            severity=SeverityLevel.MEDIUM,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=client_ip,
            description="Invalid refresh token secret or unknown session.",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token.",
        )

    # REUSE DETECTION: If this token was already rotated/revoked, revoke the entire token family!
    if rt_session.is_revoked or rt_session.replaced_by_id is not None:
        family_sessions = db.scalars(
            select(RefreshTokenSession).where(
                RefreshTokenSession.token_family_id == rt_session.token_family_id
            )
        ).all()
        for fam_sess in family_sessions:
            fam_sess.is_revoked = True
            fam_sess.revoked_reason = "token_reuse_compromise_detected"
        db.commit()

        record_security_event(
            db,
            event_type=SecurityEventType.AUTH_TOKEN_REUSE_DETECTED,
            severity=SeverityLevel.CRITICAL,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=client_ip,
            user_id=rt_session.user_id,
            description=(
                "Replay of revoked/rotated refresh token detected! Entire token family revoked."
            ),
            metadata={"token_family_id": rt_session.token_family_id, "replayed_session_id": session_id},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked.",
        )

    now = datetime.now(timezone.utc)
    expires_at = _ensure_utc(rt_session.expires_at)
    if expires_at is None or expires_at <= now:
        rt_session.is_revoked = True
        rt_session.revoked_reason = "expired"
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token expired.",
        )

    user = db.get(User, rt_session.user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account inactive.",
        )

    # Rotate: mark old session revoked & link to new child session in same family
    rt_session.is_revoked = True
    rt_session.revoked_reason = "rotated"
    rt_session.last_used_at = now
    token_resp, new_session_id = _issue_session_tokens(
        db,
        user=user,
        request=request,
        response=response,
        family_id=rt_session.token_family_id,
    )
    rt_session.replaced_by_id = new_session_id
    db.commit()
    return token_resp


def logout_user_session(
    db: Session,
    *,
    current_user: User,
    explicit_refresh_token: str | None,
    revoke_all_sessions: bool,
    request: Request,
    response: Response,
) -> None:
    """Revoke current access token JTI in Redis and revoke refresh session(s) in DB."""
    settings = get_settings()
    jwt_payload = getattr(request.state, "jwt_payload", None)
    if isinstance(jwt_payload, dict) and jwt_payload.get("jti") and jwt_payload.get("exp"):
        revoke_token_jti(str(jwt_payload["jti"]), int(jwt_payload["exp"]))

    if revoke_all_sessions:
        sessions = db.scalars(
            select(RefreshTokenSession).where(
                RefreshTokenSession.user_id == current_user.id,
                RefreshTokenSession.is_revoked.is_(False),
            )
        ).all()
        for sess in sessions:
            sess.is_revoked = True
            sess.revoked_reason = "logout_all"
    else:
        raw_rt = explicit_refresh_token or request.cookies.get(settings.refresh_cookie_name)
        if raw_rt:
            parts = split_structured_token(raw_rt)
            if parts:
                target_sess = db.get(RefreshTokenSession, parts[0])
                if target_sess and target_sess.user_id == current_user.id:
                    target_sess.is_revoked = True
                    target_sess.revoked_reason = "user_logout"
        elif isinstance(jwt_payload, dict) and jwt_payload.get("sid"):
            target_sess = db.get(RefreshTokenSession, str(jwt_payload["sid"]))
            if target_sess and target_sess.user_id == current_user.id:
                target_sess.is_revoked = True
                target_sess.revoked_reason = "user_logout"

    db.commit()
    response.delete_cookie(settings.refresh_cookie_name, path="/api/v1/auth")
    response.delete_cookie(settings.csrf_cookie_name, path="/")

    record_security_event(
        db,
        event_type=SecurityEventType.AUTH_LOGOUT,
        severity=SeverityLevel.INFORMATIONAL,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=get_client_ip(request),
        user_id=current_user.id,
        description="User session terminated and tokens revoked.",
        metadata={"revoke_all_sessions": revoke_all_sessions},
    )


def initiate_password_reset(db: Session, email: str, request: Request) -> str | None:
    """Create a time-limited Argon2id-hashed password reset token.

    Returns the raw token ONLY in non-production local environments to allow out-of-band demo verification
    without an external SMTP server; in production, never returns the token in HTTP responses.
    """
    settings = get_settings()
    user = db.scalar(select(User).where(User.email == email.lower().strip()))
    if user is None or not user.is_active:
        return None

    token_id, composite_token, token_hash = generate_structured_token()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=settings.password_reset_expire_minutes)
    reset_row = PasswordResetToken(
        id=token_id,
        user_id=user.id,
        token_hash=token_hash,
        is_used=False,
        expires_at=expires_at,
    )
    db.add(reset_row)
    db.commit()

    record_security_event(
        db,
        event_type="PASSWORD_RESET_REQUESTED",
        severity=SeverityLevel.INFORMATIONAL,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=get_client_ip(request),
        user_id=user.id,
        description="Password reset token generated for account.",
    )
    return None if settings.is_production else composite_token


def confirm_password_reset(
    db: Session,
    *,
    reset_token: str,
    new_password: str,
    request: Request,
) -> None:
    """Validate single-use password reset token, update Argon2id password, and revoke all sessions."""
    parts = split_structured_token(reset_token)
    if parts is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired password reset token.",
        )

    token_id, secret_part = parts
    reset_row = db.get(PasswordResetToken, token_id)
    now = datetime.now(timezone.utc)
    expires_at = _ensure_utc(reset_row.expires_at) if reset_row else None

    if (
        reset_row is None
        or reset_row.is_used
        or expires_at is None
        or expires_at <= now
        or not verify_secret(secret_part, reset_row.token_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired password reset token.",
        )

    user = db.get(User, reset_row.user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid account state.",
        )

    reset_row.is_used = True
    user.password_hash = hash_secret(new_password)
    user.failed_login_attempts = 0
    user.locked_until = None

    # Revoke all existing refresh sessions on credential rotation
    sessions = db.scalars(
        select(RefreshTokenSession).where(
            RefreshTokenSession.user_id == user.id,
            RefreshTokenSession.is_revoked.is_(False),
        )
    ).all()
    for sess in sessions:
        sess.is_revoked = True
        sess.revoked_reason = "password_reset"

    db.commit()
    record_security_event(
        db,
        event_type="PASSWORD_RESET_COMPLETED",
        severity=SeverityLevel.MEDIUM,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=get_client_ip(request),
        user_id=user.id,
        description="Account password reset completed and all active sessions revoked.",
    )


def begin_mfa_setup(db: Session, user: User) -> dict[str, str]:
    """Generate and encrypt a candidate TOTP secret; MFA becomes active only after code verification."""
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled on this account.",
        )
    secret = generate_totp_secret()
    user.mfa_secret_encrypted = encrypt_mfa_secret(secret)
    db.commit()
    return {
        "secret": secret,
        "provisioning_uri": build_provisioning_uri(secret, user.email),
    }


def verify_and_enable_mfa(db: Session, user: User, totp_code: str, request: Request) -> None:
    if not user.mfa_secret_encrypted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA enrollment has not been initialized.",
        )
    secret = decrypt_mfa_secret(user.mfa_secret_encrypted)
    if not verify_totp_code(user.id, secret, totp_code):
        record_security_event(
            db,
            event_type=SecurityEventType.MFA_FAILURE,
            severity=SeverityLevel.MEDIUM,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=get_client_ip(request),
            user_id=user.id,
            description="Failed TOTP verification during MFA enrollment.",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid TOTP verification code.",
        )
    user.mfa_enabled = True
    db.commit()
    record_security_event(
        db,
        event_type=SecurityEventType.MFA_ENROLLED,
        severity=SeverityLevel.INFORMATIONAL,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=get_client_ip(request),
        user_id=user.id,
        description="TOTP multi-factor authentication enabled on account.",
    )


def disable_user_mfa(
    db: Session,
    *,
    user: User,
    password: str,
    totp_code: str,
    request: Request,
) -> None:
    if not user.mfa_enabled or not user.mfa_secret_encrypted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is not active on this account.",
        )
    if not verify_secret(password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Password re-authentication failed.",
        )
    secret = decrypt_mfa_secret(user.mfa_secret_encrypted)
    if not verify_totp_code(user.id, secret, totp_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid TOTP verification code.",
        )
    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    db.commit()
    record_security_event(
        db,
        event_type="MFA_DISABLED",
        severity=SeverityLevel.MEDIUM,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=get_client_ip(request),
        user_id=user.id,
        description="TOTP multi-factor authentication disabled after step-up verification.",
    )
