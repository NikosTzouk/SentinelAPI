# SentinelAPI — Engineering Development Log

## Environment & Platform Inspection (Phase 1)
- **Host OS**: Windows 10/11 (PowerShell 5.1)
- **Available Local Runtimes**:
  - Python `3.10.0` (`backend/.venv` virtual environment)
  - Node.js `v22.14.0` & npm `10.9.2` (`npm.cmd`)
  - Git `2.39.1.windows.1`
- **Unavailable Local Daemons & Documented Engineering Mitigations**:
  - `docker` / `docker compose`, local `postgres`, and `redis-server` daemons are not installed on this workstation.
  - **Mitigations**:
    1. Full containerization (`docker-compose.yml` with PostgreSQL 16, Redis 7, Python 3.12-slim backend, Node 22 / unprivileged Nginx 1.27 frontend, and optional OWASP ZAP profile) plus GitHub Actions CI (`.github/workflows/ci-security.yml` running PostgreSQL 16 + Redis 7 service containers and Trivy container image scanning) are authored and configured.
    2. Standalone local execution uses SQLAlchemy 2.0 + Alembic supporting both `postgresql+psycopg://` and `sqlite:///./sentinelapi.db` (with `PRAGMA foreign_keys=ON`), alongside `redis-py` backed seamlessly by `fakeredis` in non-production standalone mode.

## Completed Phases & Verification Results
- [x] **Phase 1 — Architecture & Foundation**: Created modular backend/frontend/infra/docs structure, `.env.example`, hardened Dockerfiles, Nginx CSP/proxy config, and Alembic migration `0001_initial`.
- [x] **Phase 2 — Authentication & Authorization**: Implemented Argon2id (`64 MiB`, `t=2`, `p=2`), constant-time login enumeration defense, progressive lockout, `HS256` JWTs with `alg` pinning and Redis JTI revocation, `<session_id>.<secret>` Argon2id-hashed rotating refresh tokens with replay family revocation, HMAC-SHA256 CSRF cookie protection, Fernet-encrypted PyOTP MFA with Redis replay guard, and 4-role RBAC (`Administrator`, `Security Analyst`, `Developer`, `Viewer`) with BOLA & BFLA enforcement.
- [x] **Phase 3 — DemoHealth API & API Security Testing Engine**: Built synthetic DemoHealth endpoints (`/patients`, `/appointments`, `/admin/users`), isolated BOLA training fixture (disabled by default, blocked in production), and a 19-test modular HTTP/ASGI testing engine with target scope & SSRF metadata IP validation plus OWASP ZAP status bridge.
- [x] **Phase 4 — Vulnerability Management & Remediation Verification**: Implemented official FIRST.org CVSS v3.1 Base Score calculator, finding triage/filtering, prohibition of manual `Verified` overrides, and automated HTTP retest engine (`Verified` vs `Reopened`) with immutable verification logs.
- [x] **Phase 5 — Monitoring & Rate Limiting**: Implemented recursive secret sanitizer, 5 real-time event correlation rules (`DET-AUTH-001` .. `DET-TOKEN-005`), and Redis-backed per-IP, per-user, and auth-endpoint rate limiting (`HTTP 429` + `Retry-After`).
- [x] **Phase 6 & 7 — Frontend Console & PDF Reporting**: Built 8-section dark cybersecurity React/TypeScript console and ReportLab vector PDF security report generator.
- [x] **Phase 8 & 9 — Automated Testing, Security Scans & Live Browser Verification**:
  - `pytest -v`: **16 passed** (0 failures)
  - `alembic upgrade head`: **Succeeded**
  - `ruff check app`: **All checks passed (0 errors)**
  - `mypy app`: **Success: no issues found in 42 source files**
  - `bandit -r app -x app/tests`: **0 issues (0 High, 0 Medium, 0 Low)**
  - `pip-audit`: **No known vulnerabilities found**
  - `vitest run`: **5 passed (5)**
  - `eslint .` & `prettier --check`: **0 errors, all files formatted**
  - `tsc -b && vite build`: **Production bundle built cleanly**
  - **Live Browser End-to-End Verification**: Verified authentication, 19-test assessment run, isolated training fixture BOLA detection (`SAPI-2026-0001`), ownership patch enforcement, automated remediation retest (`Open -> Verified`), and Recharts dashboard telemetry at `http://127.0.0.1:5173`.
