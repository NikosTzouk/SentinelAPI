"""Authentication, MFA, token refresh, password reset, and session management endpoints."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.user import RefreshTokenSession, User
from app.schemas.api_schemas import (
    AuthTokenResponse,
    LogoutRequest,
    MFAChallengeVerifyRequest,
    MFADisableRequest,
    MFAEnrollVerifyRequest,
    PasswordChangeRequest,
    PasswordResetConfirmRequest,
    PasswordResetRequestInit,
    RefreshTokenRequest,
    SessionInfoResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.security.crypto import hash_secret, verify_secret
from app.security.rbac import get_client_ip, get_current_user
from app.services.auth_service import (
    authenticate_user,
    begin_mfa_setup,
    complete_mfa_challenge_login,
    confirm_password_reset,
    disable_user_mfa,
    initiate_password_reset,
    logout_user_session,
    register_new_user,
    rotate_refresh_session,
    verify_and_enable_mfa,
)
from app.services.event_service import record_security_event

router = APIRouter(prefix="/auth", tags=["Authentication & Identity"])


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: UserRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> UserResponse:
    user = register_new_user(db, payload, request)
    return UserResponse.model_validate(user)


@router.post("/login", response_model=AuthTokenResponse)
def login(
    payload: UserLoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    return authenticate_user(db, payload, request, response)


@router.post("/mfa/verify-login", response_model=AuthTokenResponse)
def verify_mfa_login(
    payload: MFAChallengeVerifyRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    return complete_mfa_challenge_login(
        db,
        mfa_challenge_token=payload.mfa_challenge_token,
        totp_code=payload.totp_code,
        request=request,
        response=response,
    )


@router.post("/refresh", response_model=AuthTokenResponse)
def refresh_token(
    request: Request,
    response: Response,
    payload: RefreshTokenRequest | None = None,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    explicit_rt = payload.refresh_token if payload else None
    return rotate_refresh_session(
        db,
        explicit_refresh_token=explicit_rt,
        request=request,
        response=response,
    )


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    payload: LogoutRequest | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    logout_user_session(
        db,
        current_user=current_user,
        explicit_refresh_token=payload.refresh_token if payload else None,
        revoke_all_sessions=payload.revoke_all_sessions if payload else False,
        request=request,
        response=response,
    )
    return {"message": "Session logged out and tokens revoked."}


@router.post("/password-reset/request")
def request_password_reset(
    payload: PasswordResetRequestInit,
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    dev_token = initiate_password_reset(db, payload.email, request)
    # Identical public message prevents account enumeration
    body: dict[str, Any] = {
        "message": "If an active account matches the email address, password reset instructions have been issued."
    }
    if dev_token is not None:
        body["dev_reset_token"] = dev_token
    return body


@router.post("/password-reset/confirm")
def confirm_reset(
    payload: PasswordResetConfirmRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    confirm_password_reset(
        db,
        reset_token=payload.reset_token,
        new_password=payload.new_password,
        request=request,
    )
    return {"message": "Password updated successfully. Please sign in with your new credentials."}


@router.post("/password/change")
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    if not verify_secret(payload.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect.",
        )
    current_user.password_hash = hash_secret(payload.new_password)
    db.commit()
    record_security_event(
        db,
        event_type="PASSWORD_CHANGED",
        severity="Informational",
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=get_client_ip(request),
        user_id=current_user.id,
        description="Authenticated user rotated account password.",
    )
    return {"message": "Password updated successfully."}


@router.post("/mfa/enroll")
def enroll_mfa(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    return begin_mfa_setup(db, current_user)


@router.post("/mfa/verify-enrollment")
def confirm_mfa(
    payload: MFAEnrollVerifyRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    verify_and_enable_mfa(db, current_user, payload.totp_code, request)
    return {"message": "Multi-factor authentication enabled."}


@router.post("/mfa/disable")
def disable_mfa_endpoint(
    payload: MFADisableRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    disable_user_mfa(
        db,
        user=current_user,
        password=payload.password,
        totp_code=payload.totp_code,
        request=request,
    )
    return {"message": "Multi-factor authentication disabled."}


@router.get("/sessions", response_model=list[SessionInfoResponse])
def list_my_sessions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[SessionInfoResponse]:
    rows = db.scalars(
        select(RefreshTokenSession)
        .where(RefreshTokenSession.user_id == current_user.id)
        .order_by(RefreshTokenSession.created_at.desc())
        .limit(25)
    ).all()
    return [
        SessionInfoResponse(
            id=r.id,
            token_family_id=r.token_family_id,
            ip_address=r.ip_address,
            user_agent=r.user_agent,
            is_revoked=r.is_revoked,
            created_at=r.created_at,
            last_used_at=r.last_used_at,
            expires_at=r.expires_at,
        )
        for r in rows
    ]


@router.delete("/sessions/{session_id}")
def revoke_specific_session(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    sess = db.get(RefreshTokenSession, session_id)
    if sess is None or sess.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found.",
        )
    sess.is_revoked = True
    sess.revoked_reason = "manual_session_revocation"
    db.commit()
    return {"message": "Session revoked."}
