# SentinelAPI — Threat Model (STRIDE & OWASP API Top 10)

## 1. Assets Protected
1. **Authentication Credentials & Secrets**: User password hashes, TOTP MFA seed secrets, refresh session secrets, JWT signing keys, and password reset tokens.
2. **Authorization & Tenant Isolation Boundaries**: RBAC role assignments (`Administrator`, `Security Analyst`, `Developer`, `Viewer`) and DemoHealth synthetic clinical object ownership (`PatientRecord`, `Appointment`).
3. **Security Testing Engine Execution Capability**: Outbound HTTP request runner (`httpx.AsyncClient`), which could become an SSRF or unauthorized scanning vector if left unrestricted.
4. **Audit & Verification Integrity**: Security event logs, CVSS scores, and technical remediation verification records (`is_technically_verified`).

## 2. STRIDE Threat Analysis & Implemented Countermeasures

| STRIDE Category | Threat Scenario | Concrete Mitigation Implemented |
|---|---|---|
| **Spoofing** | Attacker forges JWT via `alg: none`, weak secret, or replays stolen rotated refresh token / TOTP code. | PyJWT header `alg` allowlist pinning, 32+ byte CSPRNG production secret enforcement, Argon2id-hashed `<sid>.<secret>` refresh tokens with full `token_family_id` revocation on replay, and 90-second Redis TOTP anti-replay cache. |
| **Tampering** | Low-privilege user injects `{"role": "Administrator"}` into registration or profile update JSON, or manually sets a vulnerability to `Verified`. | Pydantic v2 `ConfigDict(extra="forbid")` on all request DTOs; backend rejects manual `status="Verified"` updates (`HTTP 400`), requiring automated HTTP retest passage. |
| **Repudiation** | Actor performs privilege changes, unauthorized access probes, or security configuration edits without attribution. | Centralized `record_security_event` logs `ADMIN_ACTION`, `AUTHZ_VIOLATION`, `AUTH_LOGIN_FAILURE`, `ACCOUNT_LOCKOUT`, and `REMEDIATION_VERIFIED` with actor ID, IP, and timestamp. |
| **Information Disclosure** | User enumerates valid emails via login timing/errors, extracts stack traces from 500 errors, or reads tokens from audit logs/PDF exports. | Dummy constant-time Argon2id verification on unknown users, uniform auth error messages, global exception handlers returning only `request_id`, and recursive `sanitize_metadata` redaction. |
| **Denial of Service** | Credential stuffing against `/auth/login` or multi-megabyte JSON bodies exhausting worker memory. | Redis-backed bucketed rate limits (`10/min` on auth endpoints, `HTTP 429` + `Retry-After`), account lockout after 5 failures, and 256 KB ASGI payload cap (`HTTP 413`). |
| **Elevation of Privilege** | Horizontal BOLA (`GET /patients/{other_id}`), vertical BFLA (`GET /admin/users`), or SSRF via Testing Engine targeting `169.254.169.254`. | `enforce_resource_ownership()` on every object lookup, `require_roles()` on privileged routes, and `validate_target_scope()` blocking unapproved external hosts and cloud metadata/link-local IPs. |
