# SentinelAPI — System Architecture

## 1. Architectural Overview

SentinelAPI is a modular API Security Engineering and Control Verification Platform combining a hardened REST backend, an executable non-destructive API security testing engine, real-time event monitoring and correlation, closed-loop remediation verification, vector PDF assessment reporting, and an integrated synthetic healthcare target (**DemoHealth API**).

```mermaid
flowchart TD
    subgraph Client["Presentation Tier"]
        UI["React + TypeScript Security Console (Vite / Nginx)"]
    end

    subgraph Gateway["ASGI Edge & Hardening Layer"]
        CORS["Strict Allowlist CORSMiddleware"]
        SHM["SecurityHardeningMiddleware (CSP, HSTS, XFO, nosniff, 256KB Cap)"]
        RL["Redis-Backed Rate Limiter (Per-IP, Per-User, Auth Quotas)"]
        ERR["Sanitized Exception Handlers (X-Request-ID, Zero Tracebacks)"]
    end

    subgraph CoreAPI["FastAPI Domain Modules (/api/v1)"]
        AUTH["Authentication & MFA Service (Argon2id, Rotating Refresh, PyOTP)"]
        RBAC["Authorization Engine (RBAC + BFLA Role Guards + BOLA Ownership)"]
        DEMO["DemoHealth Synthetic API + Isolated Local Training Fixture"]
        SCAN["API Security Testing Engine (19 Executable HTTP Control Probes)"]
        VULN["Vulnerability Management & CVSS v3.1 Calculator"]
        REM["Remediation Verification Engine (Automated Retest Audit)"]
        MON["Security Event Collector & 5 Real-Time Correlation Rules"]
        REP["ReportLab Vector PDF Reporting Engine"]
    end

    subgraph Data["Persistence & State Tier"]
        PG[("PostgreSQL 16 (SQLAlchemy 2.0 + Alembic)")]
        RD[("Redis 7 (Rate Counters, JTI Blocklist, TOTP Replay Guard)")]
        ZAP["Optional OWASP ZAP Headless Daemon"]
    end

    UI -->|HTTPS / JSON + Bearer JWT| CORS --> SHM --> RL --> ERR --> CoreAPI
    AUTH --> PG
    AUTH --> RD
    RBAC --> MON
    DEMO --> PG
    SCAN -->|Real HTTP/ASGI Requests| Gateway
    SCAN -.->|Optional API Bridge| ZAP
    SCAN --> VULN --> PG
    REM --> SCAN
    MON --> PG
    MON --> RD
    REP --> PG
```

## 2. Separation of Concerns

| Layer | Location | Responsibility |
|---|---|---|
| Configuration & Infrastructure | `backend/app/core/` | Environment validation, production secret fail-fast guards, SQLAlchemy 2.0 session factory, Redis/FakeRedis connection manager, ASGI security middleware. |
| Cryptographic & Access Security | `backend/app/security/` | Argon2id password/token hashing, Fernet TOTP encryption, PyJWT strict claim/algorithm validation, Redis JTI revocation, RBAC & BOLA/BFLA guards. |
| Domain Models & Migrations | `backend/app/models/`, `migrations/` | Typed SQLAlchemy 2.0 ORM tables and Alembic schema versioning. |
| DTO & Input Validation | `backend/app/schemas/` | Pydantic v2 request/response contracts enforcing `extra="forbid"` to eliminate mass-assignment vectors. |
| Business & Security Services | `backend/app/services/` | Session rotation & replay family revocation, CVSS v3.1 math engine, vulnerability triage, event correlation rules, and ReportLab PDF generation. |
| Executable Testing Engine | `backend/app/scanners/` | Modular 19-test registry, target scope/SSRF validator, non-destructive HTTP/ASGI runner, and automated remediation retester. |
| Frontend Security Console | `frontend/src/` | Dark-mode TypeScript SaaS console consuming live REST endpoints across all 8 operational modules. |

## 3. Distributed Deployment Considerations

- **Stateless Access Verification with Shared Revocation**: Access JWTs (`15m` TTL) are verified statelessly via HMAC-SHA256 while immediate logout and single-use MFA challenge consumption check shared Redis `revoked_jti:<jti>` keys across horizontal backend replicas.
- **Shared Rate-Limit & Correlation Counters**: Sliding/bucketed rate-limit windows (`rl:ip:*`, `rl:user:*`, `rl:auth:*`) and correlation counters (`det_counter:*`) execute atomic Redis pipelines (`INCR` + `TTL` + `EXPIRE`), ensuring consistent enforcement behind load balancers when `X-Forwarded-For` is set by trusted ingress proxies (`--proxy-headers`).
- **Database Concurrency**: SQLAlchemy 2.0 is configured with `pool_pre_ping=True`, explicit pool sizing (`pool_size=10`, `max_overflow=20`), and transactional refresh token rotation so concurrent token replay attempts reliably trigger family revocation.
