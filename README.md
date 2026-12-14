# SentinelAPI — API Security Engineering & Verification Platform

SentinelAPI is a production-grade **API Security Engineering, Automated Control Verification, Vulnerability Management, Event Detection, and Closed-Loop Remediation Platform** built around an integrated synthetic healthcare REST service (**DemoHealth API**).

Rather than displaying static or simulated findings, SentinelAPI executes **19 real, non-destructive HTTP security control tests** mapped to the **OWASP API Security Top 10 (2023)**, **CWE**, and official **FIRST.org CVSS v3.1 Base Score equations**, tracks findings through engineering triage, enforces real-time correlation rules against sanitized audit telemetry, technically verifies remediations via automated HTTP retesting, and exports vector PDF security assessment reports.

![SentinelAPI Security Posture Overview](docs/assets/overview-dashboard.png)

---

## 1. Main Features

- **Authentication & Identity Security (Module A)**:
  - Memory-hard **Argon2id** (`64 MiB`, `t=2`, `p=2`) password hashing with constant-time dummy verification against user enumeration.
  - Short-lived `HS256` access JWTs (`15m`) with strict `alg` header pinning (`alg: none` blocked) and Redis JTI blocklist revocation on logout.
  - Structured `<session_id>.<secret>` rotating refresh tokens (Argon2id-hashed at rest — zero plaintext tokens stored) with **automatic token family revocation** on replay detection (`DET-TOKEN-005`).
  - Double-submit + session-bound HMAC-SHA256 CSRF protection on cookie-authenticated refresh flows.
  - **RFC 6238 TOTP Multi-Factor Authentication** (`PyOTP`) with Fernet-encrypted secrets at rest and 90-second Redis OTP anti-replay enforcement.
  - Progressive failed-login tracking, temporary account lockout, and single-use Argon2id-hashed password reset workflow.
- **Authorization & Access Control (Module B)**:
  - Server-enforced RBAC across four roles: `Administrator`, `Security Analyst`, `Developer`, and `Viewer`.
  - **BOLA / IDOR** enforcement (`enforce_resource_ownership`) across DemoHealth `PatientRecord` and `Appointment` entities.
  - **BFLA** endpoint role guards (`require_roles`) and strict Pydantic v2 `ConfigDict(extra="forbid")` DTOs blocking mass-assignment privilege escalation.
- **Executable API Security Testing Engine (Module C)**:
  - Modular 19-test registry covering **Authentication**, **Authorization**, **Input Validation**, **API Configuration**, and **Business Logic** state machines.
  - Strict target origin allowlist validation and cloud metadata / link-local SSRF blocking (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`).
  - Optional headless **OWASP ZAP** daemon status bridge and OpenAPI baseline wrapper (`infra/scripts/zap-baseline.sh`).
- **Vulnerability Management & Closed-Loop Remediation Verification (Modules D & G)**:
  - Mathematical **CVSS v3.1 Base Score calculator** implementing the official FIRST.org specification from explicit vector strings.
  - Hard separation between manual status updates (`In Progress`, `Fixed`, `Accepted Risk`) and technical verification: manual `Verified` updates are rejected (`HTTP 400`); findings transition to **`Verified`** (`is_technically_verified=True`) **only** when the linked automated HTTP test passes upon retest (or transition to **`Reopened`** if the defect persists).
- **Security Event Monitoring & Rate Limiting (Modules E & F)**:
  - Recursive secret/token/cookie redaction (`app/utils/sanitizer.py`) guaranteeing zero sensitive credentials in logs or reports.
  - Five real-time correlation rules (`DET-AUTH-001` through `DET-TOKEN-005`) detecting brute-force logins, repeated BOLA/BFLA denials, invalid JWT bursts, rate-limit floods, and refresh token replay.
  - Configurable Redis-backed per-IP, per-user, and authentication-endpoint rate limits returning `HTTP 429` + `Retry-After` and `X-RateLimit-*` headers.
- **Vector PDF Security Reporting Engine (Module H)**:
  - Generates shareable multi-section PDF reports (Executive Summary, Scope, OWASP Methodology, 0–100 Posture Score, Severity Distribution, Detailed Sanitized Findings, and Verification Audit Trail) while clearly attributing automated test findings vs. manual entries.

---

## 2. Technology Stack

| Tier | Technologies |
|---|---|
| **Backend API** | Python 3.12 (compatible with 3.10+), FastAPI, Pydantic v2, SQLAlchemy 2.0, Alembic, HTTPX |
| **Security & Crypto** | Argon2id (`argon2-cffi`), PyJWT, Cryptography (`Fernet`), PyOTP, ReportLab |
| **Data & State** | PostgreSQL 16 (`psycopg` v3), Redis 7 (`redis-py` + embedded `FakeRedis` dev fallback) |
| **Frontend Console** | React 18, TypeScript 5, Vite 6, Tailwind CSS, shadcn-pattern UI primitives, Recharts, Lucide Icons |
| **DevSecOps & QA** | Pytest, Vitest, Testing Library, Ruff, Mypy, Bandit, pip-audit, ESLint, Prettier, Docker Compose, Trivy, GitHub Actions |

---

## 3. System Architecture

```mermaid
flowchart LR
    UI["React + TypeScript Console"] -->|Bearer JWT + CSRF| Edge["SecurityHardeningMiddleware + Redis Rate Limiter"]
    Edge --> Auth["Auth + TOTP MFA + RBAC"]
    Edge --> Demo["DemoHealth Synthetic API"]
    Edge --> Ops["Testing Engine + Vuln Mgmt + Remediation + PDF Reports"]
    Ops -->|Safe HTTP Probes| Edge
    Auth --> PG[("PostgreSQL 16")]
    Auth --> RD[("Redis 7")]
    Demo --> PG
    Ops --> PG
    Ops --> RD
```

Full engineering design documentation:
- [System Architecture](docs/architecture/system-architecture.md)
- [Data Flows & Sequence Diagrams](docs/architecture/data-flow.md)
- [STRIDE Threat Model](docs/security/threat-model.md)
- [Security Controls & OWASP API Top 10 Mapping](docs/security/security-controls.md)
- [Authentication & Session Design](docs/security/authentication-design.md)
- [Authorization & RBAC/BOLA Design](docs/security/authorization-design.md)
- [Security Testing Methodology](docs/testing/testing-methodology.md)
- [Registered Security Test Cases (19 Tests)](docs/testing/security-test-cases.md)
- [Vulnerability & Remediation Verification Workflow](docs/security/vulnerability-remediation.md)
- [Architecture Decision Records](docs/decisions/architecture-decisions.md)

---

## 4. Deployment with Docker Compose (Recommended)

```bash
cp .env.example .env
docker compose up --build -d
```

- **Frontend Security Console**: `http://127.0.0.1:8080`
- **Backend REST API & OpenAPI Docs (dev mode)**: `http://127.0.0.1:8000/docs`
- **Optional OWASP ZAP Headless Profile**:
  ```bash
  docker compose --profile zap up -d
  ./infra/scripts/zap-baseline.sh
  ```

---

## 5. Standalone Local Installation (Without Docker)

SentinelAPI runs cleanly on workstations without Docker by utilizing SQLite (`sqlite:///./sentinelapi.db`) and an embedded Redis-protocol server (`FakeRedis`) when external PostgreSQL/Redis daemons are not configured:

### Backend
```bash
cd backend
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```
Open `http://127.0.0.1:5173`. Vite automatically proxies `/api` requests to `http://127.0.0.1:8000`.

---

## 6. Local Development Demo Credentials

Seeded automatically in non-production environments (`SEED_DEMO_DATA=true`) using synthetic RFC 2606 `@sentinelapi.example.com` identities:

| Role | Username | Email | Local Dev Password |
|---|---|---|---|
| **Administrator** | `admin` | `admin@sentinelapi.example.com` | `Admin#Sentinel2026!` |
| **Security Analyst** | `analyst` | `analyst@sentinelapi.example.com` | `Analyst#Sentinel2026!` |
| **Developer** | `developer` | `developer@sentinelapi.example.com` | `Dev#Sentinel2026!` |
| **Viewer** | `viewer` | `viewer@sentinelapi.example.com` | `Viewer#Sentinel2026!` |

> **Security Note**: Demo seeding and the isolated BOLA training fixture (`/api/v1/training/bola-fixture/patients/{id}`) are disabled/blocked when `APP_ENV=production`.

---

## 7. Running Automated Tests & Security Checks

### Backend Test & Security Suite
```bash
cd backend
pytest -v
ruff check app
mypy app
bandit -r app -x app/tests
pip-audit
```

### Frontend Test, Lint & Production Build
```bash
cd frontend
npm test
npm run lint
npm run format:check
npm run build
```

---

## 8. Security Limitations & Scope Boundaries

1. **Standards & Compliance Disclaimer**: SentinelAPI maps engineering controls to OWASP API Security Top 10 (2023) and CWE categories for technical transparency, but does **not** constitute or claim ISO 27001, SOC 2, HIPAA, or PCI-DSS compliance.
2. **Non-Destructive Control Verification Scope**: The built-in testing engine verifies deterministic HTTP authentication, authorization, validation, header, and workflow state-machine controls. It is not a fuzzer or exploit framework and does not replace manual penetration testing of complex multi-service business logic.
3. **Key Management in Production**: Local defaults use development keys; production deployments (`APP_ENV=production`) enforce strong 32+ character CSPRNG secrets at startup and should source secrets from an external secret manager (AWS Secrets Manager, HashiCorp Vault, or Kubernetes Sealed Secrets) behind TLS 1.2+/1.3 ingress termination.
4. **Out-of-Band Email Delivery**: Password reset returns `dev_reset_token` only in non-production environments so local workflows can be verified without external SMTP credentials; production mode suppresses token output and requires an SMTP/transactional mail provider hook.

---

## 9. Project Roadmap

- Asynchronous background scan workers (Celery / Arq over Redis) for scheduled recurring posture verification.
- Asymmetric `EdDSA` / `RS256` JWT key rotation with JWKS endpoint publishing (`/.well-known/jwks.json`).
- OpenAPI 3.1 schema upload parser to automatically synthesize parameter boundary tests for arbitrary third-party internal microservices.
- Webhook & SIEM alert forwarding (CEF / OpenTelemetry OTLP security event export).
