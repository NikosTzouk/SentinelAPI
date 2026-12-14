"""Role-Based Access Control (RBAC), BFLA endpoint guards, and BOLA resource ownership checks."""
from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.enums import SecurityEventType, SeverityLevel, UserRole
from app.models.user import User
from app.security.jwt_tokens import TokenValidationError, decode_and_validate_token
from app.services.event_service import record_security_event

bearer_scheme = HTTPBearer(auto_error=False)

ROLE_PERMISSIONS: dict[str, set[str]] = {
    UserRole.ADMINISTRATOR.value: {
        "users:manage",
        "config:manage",
        "tests:run",
        "tests:read",
        "findings:read",
        "findings:write",
        "findings:verify",
        "events:read",
        "reports:generate",
        "reports:read",
        "patients:read_all",
        "patients:write_own",
    },
    UserRole.SECURITY_ANALYST.value: {
        "tests:run",
        "tests:read",
        "findings:read",
        "findings:write",
        "findings:verify",
        "events:read",
        "reports:generate",
        "reports:read",
        "patients:write_own",
    },
    UserRole.DEVELOPER.value: {
        "tests:read",
        "findings:read",
        "findings:update_progress",
        "events:read",
        "reports:read",
        "patients:write_own",
    },
    UserRole.VIEWER.value: {
        "tests:read",
        "findings:read",
        "reports:read",
        "patients:write_own",
    },
}


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client and request.client.host:
        return str(request.client.host)[:64]
    return "127.0.0.1"


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate request via Bearer JWT and return active User model."""
    client_ip = get_client_ip(request)
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_and_validate_token(credentials.credentials, expected_type="access")
    except TokenValidationError as exc:
        record_security_event(
            db,
            event_type=SecurityEventType.AUTH_INVALID_TOKEN,
            severity=SeverityLevel.MEDIUM,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=client_ip,
            description=f"Rejected invalid access JWT ({exc.reason}).",
            metadata={"reason": exc.reason},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user_id = str(payload.get("sub", ""))
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        record_security_event(
            db,
            event_type=SecurityEventType.AUTH_INVALID_TOKEN,
            severity=SeverityLevel.MEDIUM,
            endpoint=request.url.path,
            http_method=request.method,
            source_ip=client_ip,
            description="Access token referenced inactive or nonexistent account.",
            metadata={"reason": "inactive_or_missing_subject"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Store authenticated context on request.state for downstream audit/rate-limit hooks
    request.state.user_id = user.id
    request.state.user_role = user.role
    request.state.jwt_payload = payload
    return user


def require_roles(*allowed_roles: UserRole) -> Callable[..., User]:
    """Enforce Function-Level Authorization (BFLA defense) for specific RBAC roles."""
    allowed_values = {role.value for role in allowed_roles}

    def _role_guard(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if current_user.role not in allowed_values:
            record_security_event(
                db,
                event_type=SecurityEventType.AUTHZ_VIOLATION,
                severity=SeverityLevel.HIGH,
                endpoint=request.url.path,
                http_method=request.method,
                source_ip=get_client_ip(request),
                user_id=current_user.id,
                description=(
                    f"BFLA prevented: role '{current_user.role}' attempted restricted action "
                    f"on {request.method} {request.url.path}."
                ),
                metadata={
                    "violation_type": "BFLA",
                    "user_role": current_user.role,
                    "required_roles": sorted(allowed_values),
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation.",
            )
        return current_user

    return _role_guard


def enforce_resource_ownership(
    db: Session,
    *,
    request: Request,
    current_user: User,
    resource_owner_id: str,
    resource_type: str,
    resource_id: str,
    allow_admin: bool = True,
    extra_authorized_user_ids: set[str] | None = None,
) -> None:
    """Enforce Object-Level Authorization (BOLA / IDOR defense) on protected domain objects."""
    if current_user.id == resource_owner_id:
        return
    if allow_admin and current_user.role == UserRole.ADMINISTRATOR.value:
        return
    if extra_authorized_user_ids and current_user.id in extra_authorized_user_ids:
        return

    record_security_event(
        db,
        event_type=SecurityEventType.AUTHZ_VIOLATION,
        severity=SeverityLevel.HIGH,
        endpoint=request.url.path,
        http_method=request.method,
        source_ip=get_client_ip(request),
        user_id=current_user.id,
        description=(
            f"BOLA/IDOR prevented: user '{current_user.username}' ({current_user.role}) "
            f"attempted unauthorized access to {resource_type} '{resource_id}'."
        ),
        metadata={
            "violation_type": "BOLA",
            "resource_type": resource_type,
            "resource_id": resource_id,
            "user_role": current_user.role,
        },
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Access to the requested resource is forbidden.",
    )


def has_permission(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, set())
