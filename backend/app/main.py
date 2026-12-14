"""SentinelAPI — FastAPI Entrypoint, Lifespan Initialization, CORS, and Hardening Middleware."""
from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import models as _registered_models  # noqa: F401
from app.api import auth, demohealth, security, users
from app.core.config import get_settings
from app.core.database import Base, SessionLocal, engine
from app.core.middleware import SecurityHardeningMiddleware, register_exception_handlers
from app.core.redis_client import redis_manager
from app.services.seed_service import seed_demo_environment


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    Base.metadata.create_all(bind=engine)
    if settings.seed_demo_data and not settings.is_production:
        with SessionLocal() as db:
            seed_demo_environment(db)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "SentinelAPI — Production-Grade API Security Engineering, Automated Control Verification, "
            "Vulnerability Management, Event Detection, and Remediation Verification Platform."
        ),
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        lifespan=lifespan,
    )

    register_exception_handlers(app)

    # Note on Starlette middleware order: last added wraps outermost.
    app.add_middleware(SecurityHardeningMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Request-ID"],
        expose_headers=[
            "X-Request-ID",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
            "Retry-After",
            "X-Report-ID",
        ],
    )

    prefix = settings.api_v1_prefix

    @app.get(f"{prefix}/health", tags=["System Health"])
    def health_check() -> dict[str, Any]:
        return {
            "status": "healthy",
            "service": settings.app_name,
            "version": settings.app_version,
            "environment": settings.app_env,
            "redis_connected": redis_manager.ping(),
            "redis_mode": redis_manager.mode,
            "docs_exposed": settings.docs_enabled,
        }

    app.include_router(auth.router, prefix=prefix)
    app.include_router(users.router, prefix=prefix)
    app.include_router(demohealth.router, prefix=prefix)
    app.include_router(security.router, prefix=prefix)

    return app


app = create_app()
