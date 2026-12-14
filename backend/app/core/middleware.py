"""HTTP Security Headers, Payload Size Guard, Rate Limiting (Module F), and Safe Error Handlers."""
from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.redis_client import redis_manager
from app.models.enums import SecurityEventType, SeverityLevel
from app.security.jwt_tokens import TokenValidationError, decode_and_validate_token
from app.security.rbac import get_client_ip
from app.services.config_service import get_runtime_security_settings
from app.services.event_service import record_security_event

logger = logging.getLogger(__name__)

AUTH_RATE_LIMITED_PATHS = {
    "/api/v1/auth/login",
    "/api/v1/auth/register",
    "/api/v1/auth/mfa/verify-login",
    "/api/v1/auth/password-reset/request",
    "/api/v1/auth/password-reset/confirm",
}


class SecurityHardeningMiddleware(BaseHTTPMiddleware):
    """Applies request size limits, Redis-backed rate limiting, and defensive HTTP headers."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        settings = get_settings()
        request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
        request.state.request_id = request_id

        # 1. Payload size cap (defense against oversized JSON / memory exhaustion DoS)
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit():
            if int(content_length) > settings.max_request_body_bytes:
                return self._apply_security_headers(
                    JSONResponse(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        content={
                            "detail": "Request payload exceeds maximum permitted size.",
                            "request_id": request_id,
                        },
                    ),
                    request,
                    request_id,
                )

        body_bytes = await request.body()
        if len(body_bytes) > settings.max_request_body_bytes:
            return self._apply_security_headers(
                JSONResponse(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    content={
                        "detail": "Request payload exceeds maximum permitted size.",
                        "request_id": request_id,
                    },
                ),
                request,
                request_id,
            )

        # 2. Configurable Redis-backed Rate Limiting (Per-IP, Per-User, and Auth Endpoint limits)
        rate_headers: dict[str, str] = {}
        path = request.url.path
        if path.startswith("/api/"):
            with SessionLocal() as db:
                rt_cfg = get_runtime_security_settings(db)
                if rt_cfg.rate_limit_enabled:
                    client_ip = get_client_ip(request)
                    user_sub = self._extract_verified_subject(request)

                    if path in AUTH_RATE_LIMITED_PATHS:
                        limit = rt_cfg.rate_limit_auth_per_minute
                        rl_key = f"rl:auth:{client_ip}"
                    elif user_sub:
                        limit = rt_cfg.rate_limit_user_per_minute
                        rl_key = f"rl:user:{user_sub}"
                    else:
                        limit = rt_cfg.rate_limit_default_per_minute
                        rl_key = f"rl:ip:{client_ip}"

                    count, ttl = redis_manager.incr_window(rl_key, 60)
                    remaining = max(0, limit - count)
                    rate_headers = {
                        "X-RateLimit-Limit": str(limit),
                        "X-RateLimit-Remaining": str(remaining),
                        "X-RateLimit-Reset": str(ttl),
                    }

                    if count > limit:
                        record_security_event(
                            db,
                            event_type=SecurityEventType.RATE_LIMIT_EXCEEDED,
                            severity=SeverityLevel.MEDIUM,
                            endpoint=path,
                            http_method=request.method,
                            source_ip=client_ip,
                            user_id=user_sub,
                            description=(
                                f"Rate limit exceeded on {path} (count={count}, limit={limit}/min)."
                            ),
                            metadata={"count": count, "limit": limit, "retry_after": ttl},
                        )
                        resp_429 = JSONResponse(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            content={
                                "detail": "Rate limit exceeded. Please retry after the cooldown window.",
                                "retry_after_seconds": ttl,
                                "request_id": request_id,
                            },
                            headers={**rate_headers, "Retry-After": str(ttl)},
                        )
                        return self._apply_security_headers(resp_429, request, request_id)

        response = await call_next(request)
        for hk, hv in rate_headers.items():
            response.headers[hk] = hv
        return self._apply_security_headers(response, request, request_id)

    @staticmethod
    def _extract_verified_subject(request: Request) -> str | None:
        auth_header = request.headers.get("authorization", "")
        if not auth_header.lower().startswith("bearer "):
            return None
        raw_token = auth_header[7:].strip()
        if not raw_token:
            return None
        try:
            payload = decode_and_validate_token(raw_token, expected_type="access")
            return str(payload.get("sub")) if payload.get("sub") else None
        except TokenValidationError:
            return None

    @staticmethod
    def _apply_security_headers(response: Response, request: Request, request_id: str) -> Response:
        settings = get_settings()
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
        if settings.is_production and "server" in response.headers:
            del response.headers["server"]
        return response


def register_exception_handlers(app: FastAPI) -> None:
    """Ensure errors return structured JSON without leaking internal stack traces or secrets."""

    @app.exception_handler(StarletteHTTPException)
    async def _http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        headers = dict(exc.headers) if exc.headers else {}
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "request_id": req_id},
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        sanitized_errors: list[dict[str, Any]] = []
        for err in exc.errors():
            sanitized_errors.append(
                {
                    "loc": [str(part) for part in err.get("loc", ())],
                    "msg": str(err.get("msg", "Invalid input.")),
                    "type": str(err.get("type", "value_error")),
                }
            )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "detail": "Request validation failed.",
                "errors": sanitized_errors,
                "request_id": req_id,
            },
        )

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        logger.error("Unhandled server exception [request_id=%s]: %s", req_id, exc.__class__.__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": "An internal error occurred while processing the request.",
                "request_id": req_id,
            },
        )
