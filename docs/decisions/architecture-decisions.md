# SentinelAPI — Architecture Decision Records (ADRs)

## ADR-001: Structured `<session_id>.<secret>` Refresh Tokens Hashed with Argon2id
- **Context**: Storing plaintext refresh tokens in a database turns SQL read access or backup leakage into full session takeover, whereas pure Argon2id hashes cannot be queried by equality because each hash has a random salt.
- **Decision**: Format refresh and password-reset tokens as `<uuid4_id>.<256bit_csprng_secret>`. Persist `uuid4_id` as the primary key and store only `Argon2id(secret)` in `token_hash`.
- **Consequence**: $O(1)$ indexed session lookup combined with full memory-hard Argon2id offline cracking resistance and family-wide replay revocation (`token_family_id`).

## ADR-002: Dual ASGI / Network HTTP Transport in Security Testing Engine
- **Context**: Running automated HTTP scans from an API endpoint against the same single-process local development server over loopback TCP can cause worker exhaustion or require complex multi-port orchestration during CI unit tests.
- **Decision**: Use `httpx.AsyncClient` with `httpx.ASGITransport(app=fastapi_app)` when assessing the local application origin, and standard `httpx.AsyncClient` network sockets for explicitly scope-authorized external targets.
- **Consequence**: Every test traverses the complete FastAPI/Starlette middleware, authentication, RBAC, rate-limiting, and SQLAlchemy stack with zero mock shortcuts and deterministic sub-second CI execution.

## ADR-003: Redis-First State with Embedded `FakeRedis` Development Fallback
- **Context**: Production deployments require distributed Redis for rate limiting, TOTP replay blocking, and JWT JTI revocation, while standalone developer workstations without Docker still need genuine Redis command execution without brittle stubs.
- **Decision**: Use `redis-py` pipelines against `REDIS_URL` in Docker Compose and CI, and transparently fall back to `fakeredis.FakeStrictRedis` ONLY when `APP_ENV != "production"` and `REDIS_FALLBACK_ENABLED=true`.
- **Consequence**: Production fails closed if Redis is unreachable, while local development executes identical Redis pipeline commands (`INCR`, `TTL`, `EXPIRE`, `SETEX`) out of the box.

## ADR-004: Pure-Python Vector PDF Reporting via ReportLab
- **Context**: HTML-to-PDF engines such as WeasyPrint depend on OS-specific Cairo/Pango/GTK shared libraries that frequently break clean local installs on Windows workstations and slim containers.
- **Decision**: Build the security reporting engine (`app/services/report_service.py`) on ReportLab Platypus vector primitives.
- **Consequence**: Cross-platform deterministic PDF generation across Linux containers, GitHub Actions, and Windows workstations with zero native C library friction.
