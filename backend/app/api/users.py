"""User profile, RBAC role administration, and runtime security configuration endpoints."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.enums import SecurityEventType, SeverityLevel, UserRole
from app.models.user import User
from app.schemas.api_schemas import (
    AdminUserRoleUpdateRequest,
    RuntimeSecuritySettingsPayload,
    UserProfileUpdateRequest,
    UserResponse,
)
from app.security.rbac import (
    ROLE_PERMISSIONS,
    get_client_ip,
    get_current_user,
    require_roles,
)
from app.services.config_service import (
    get_runtime_security_settings,
    update_runtime_security_settings,
)
from app.services.event_service import record_security_event

router = APIRouter(tags=["Users & Administration"])


@router.get("/users/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)


@router.patch("/users/me", response_model=UserResponse)
def update_my_profile(
    payload: UserProfileUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserResponse:
    current_user.full_name = payload.full_name.strip()
    db.commit()
    db.refresh(current_user)
    return UserResponse.model_validate(current_user)


@router.get("/users/ assignable", include_in_schema=False)
@router.get("/users/assignable", response_model=list[UserResponse])
def list_assignable_users(
    _current_user: User = Depends(
        require_roles(UserRole.ADMINISTRATOR, UserRole.SECURITY_ANALYST, UserRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
) -> list[UserResponse]:
    """Return active users eligible for remediation assignment."""
    users = db.scalars(
        select(User).where(User.is_active.is_(True)).order_by(User.username.asc())
    ).all()
    return [UserResponse.model_validate(u) for u in users]


@router.get("/admin/users", response_model=list[UserResponse])
def admin_list_users(
    _admin: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: Session = Depends(get_db),
) -> list[UserResponse]:
    users = db.scalars(select(User).order_by(User.created_at.asc())).all()
    return [UserResponse.model_validate(u) for u in users]


@router.patch("/admin/users/{user_id}/role", response_model=UserResponse)
def admin_update_user_role(
    user_id: str,
    payload: AdminUserRoleUpdateRequest,
    request: Request,
    admin: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: Session = Depends(get_db),
) -> UserResponse:
    target_user = db.get(User, user_id)
    if target_user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if target_user.id == admin.id and (
        payload.role != UserRole.ADMINISTRATOR or not payload.is_active
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot demote or deactivate their own active session account.",
        )

    previous_role = target_user.role
    target_user.role = payload.role.value
    target_user.is_active = payload.is_active
    if payload.is_active:
        target_user.locked_until = None
        target_user.failed_login_attempts = 0
    db.commit()
    db.refresh(target_user)

    record_security_event(
        db,
        event_type=SecurityEventType.ADMIN_ACTION,
        severity=SeverityLevel.MEDIUM,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=get_client_ip(request),
        user_id=admin.id,
        description=(
            f"Admin updated user '{target_user.username}' role from '{previous_role}' "
            f"to '{target_user.role}' (active={target_user.is_active})."
        ),
        metadata={
            "target_user_id": target_user.id,
            "previous_role": previous_role,
            "new_role": target_user.role,
            "is_active": target_user.is_active,
        },
    )
    return UserResponse.model_validate(target_user)


@router.get("/admin/rbac-matrix")
def get_rbac_matrix(
    _user: User = Depends(get_current_user),
) -> dict[str, list[str]]:
    return {role: sorted(perms) for role, perms in ROLE_PERMISSIONS.items()}


@router.get("/settings/security", response_model=RuntimeSecuritySettingsPayload)
def read_security_settings(
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RuntimeSecuritySettingsPayload:
    return get_runtime_security_settings(db)


@router.put("/settings/security", response_model=RuntimeSecuritySettingsPayload)
def write_security_settings(
    payload: RuntimeSecuritySettingsPayload,
    request: Request,
    admin: User = Depends(require_roles(UserRole.ADMINISTRATOR)),
    db: Session = Depends(get_db),
) -> RuntimeSecuritySettingsPayload:
    updated = update_runtime_security_settings(db, payload, admin.id)
    record_security_event(
        db,
        event_type=SecurityEventType.ADMIN_ACTION,
        severity=SeverityLevel.MEDIUM,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=get_client_ip(request),
        user_id=admin.id,
        description="Runtime security and rate-limiting settings updated.",
        metadata=updated.model_dump(),
    )
    return updated


@router.get("/endpoints/catalog")
def list_api_endpoints(
    request: Request,
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """Inspect live registered FastAPI routes for the API Endpoints inventory view."""
    catalog: list[dict[str, Any]] = []
    for route in request.app.routes:
        methods = sorted(
            m for m in getattr(route, "methods", set()) if m not in {"HEAD", "OPTIONS"}
        )
        path = getattr(route, "path", "")
        if not path.startswith("/api/"):
            continue
        tags = list(getattr(route, "tags", []))
        is_training = "/training/" in path
        requires_auth = not any(
            path.endswith(pub)
            for pub in (
                "/health",
                "/auth/login",
                "/auth/register",
                "/auth/refresh",
                "/auth/mfa/verify-login",
                "/auth/password-reset/request",
                "/auth/password-reset/confirm",
            )
        )
        for method in methods:
            catalog.append(
                {
                    "method": method,
                    "path": path,
                    "name": getattr(route, "name", ""),
                    "tags": tags or ["Core"],
                    "requires_auth": requires_auth,
                    "is_training_fixture": is_training,
                }
            )
    catalog.sort(key=lambda item: (item["path"], item["method"]))
    return catalog
