# SentinelAPI — Security Controls & OWASP API Top 10 Mapping

> **Important Note on Standards**: The mappings below document engineering alignment with OWASP API Security Top 10 (2023) and CWE controls. SentinelAPI does not claim formal certification or compliance with ISO 27001, SOC 2, HIPAA, or PCI-DSS, which require independent organizational audits.

## OWASP API Security Top 10 (2023) Coverage Matrix

| OWASP Category | Preventive Control in SentinelAPI | Verification Test ID(s) |
|---|---|---|
| **API1:2023 Broken Object Level Authorization** | `enforce_resource_ownership()` validates `owner_user_id` / `assigned_clinician_id` on every `PatientRecord` and `Appointment` read/write. | `AUTHZ-001`, `TRAIN-BOLA-001`, `LOGIC-002` |
| **API2:2023 Broken Authentication** | Argon2id (`64 MiB`, `t=2`, `p=2`), short-lived JWTs (`15m`), refresh token family rotation & replay revocation, encrypted TOTP MFA + anti-replay, progressive lockout. | `AUTH-001`, `AUTH-002`, `AUTH-003`, `AUTH-004`, `AUTH-005` |
| **API3:2023 Broken Object Property Level Authorization** | Strict input schemas (`extra="forbid"`) separating user-editable fields from `role`, `is_active`, and `is_technically_verified`; explicit output schemas omitting `password_hash` and `mfa_secret_encrypted`. | `AUTHZ-003` |
| **API4:2023 Unrestricted Resource Consumption** | Redis-backed per-IP, per-user, and auth-endpoint rate limits emitting `429` + `Retry-After`; 256 KB request body limit (`413`); bounded query pagination. | `INPUT-004`, `CONF-003` |
| **API5:2023 Broken Function Level Authorization** | Declarative `Depends(require_roles(...))` enforcing RBAC permissions across administrative, scanner, remediation, and monitoring endpoints. | `AUTHZ-002` |
| **API6:2023 Unrestricted Access to Sensitive Business Flows** | Finite state machine (`ALLOWED_APPOINTMENT_TRANSITIONS`) preventing illegal workflow jumps (`SCHEDULED -> COMPLETED`) and automated login throttling. | `LOGIC-001` |
| **API7:2023 Server-Side Request Forgery (SSRF)** | `validate_target_scope()` restricts Testing Engine targets to `ALLOWED_TEST_TARGETS` by default and hard-blocks link-local/metadata addresses (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`). | Tested in `test_full_security_test_engine_execution_and_scope_validation` |
| **API8:2023 Security Misconfiguration** | Middleware injects `CSP`, `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`; explicit CORS origin allowlist; `/docs` disabled in production; stack traces suppressed. | `CONF-001`, `CONF-002`, `CONF-004`, `INPUT-001`, `INPUT-002`, `INPUT-003` |
| **API9:2023 Improper Inventory Management** | Live route introspection (`/api/v1/endpoints/catalog`) surfaces all active endpoints, auth requirements, and training fixture status; training fixtures are disabled by default and blocked when `APP_ENV=production`. | Verified in startup validation & endpoint catalog |
| **API10:2023 Unsafe Consumption of APIs** | Optional OWASP ZAP client enforces strict `1.5s` timeouts and explicit error handling without trusting external payloads. | Verified in ZAP integration bridge |
