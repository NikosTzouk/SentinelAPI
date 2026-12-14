# SentinelAPI — Data Flow & Lifecycle Diagrams

## 1. Authentication, TOTP MFA & Refresh Token Rotation Flow

```mermaid
sequenceDiagram
    actor User
    participant UI as React Console
    participant API as Auth API (/api/v1/auth)
    participant DB as PostgreSQL
    participant Redis as Redis Store

    User->>UI: Enter Identifier + Password
    UI->>API: POST /auth/login
    API->>Redis: Check rl:auth:<ip> quota
    API->>DB: Lookup User & Check Lockout
    Note over API: Constant-time Argon2id verify (or dummy hash if user missing)
    alt MFA Enabled on Account
        API-->>UI: 200 {mfa_required: true, mfa_challenge_token}
        User->>UI: Enter 6-digit TOTP Code
        UI->>API: POST /auth/mfa/verify-login
        API->>Redis: Check totp_replay:<uid>:<code>
        API->>Redis: Mark challenge JTI revoked & store 90s TOTP replay guard
    end
    API->>DB: Insert RefreshTokenSession (Argon2id hash of secret)
    API-->>UI: Access JWT + Composite Refresh Token (<sid>.<secret>) + CSRF Token
```

## 2. Closed-Loop Vulnerability Detection & Remediation Verification Flow

```mermaid
sequenceDiagram
    actor Analyst as Security Analyst
    actor Dev as API Developer
    participant Runner as Security Test Runner
    participant Target as Target API / Training Fixture
    participant VulnDB as PostgreSQL (Findings & Logs)

    Analyst->>Runner: POST /api/v1/security/tests/run
    Runner->>Runner: Validate Target Origin Scope & Block SSRF Metadata IPs
    Runner->>Target: Execute Safe HTTP Control Probes (e.g., TRAIN-BOLA-001)
    Target-->>Runner: HTTP 200 (Cross-user synthetic record returned!)
    Runner->>VulnDB: Auto-create Finding SAPI-YYYY-NNNN (Status: Open, CVSS 6.5)
    Runner->>VulnDB: Provision RemediationTask (Status: Pending)
    Dev->>VulnDB: PATCH /vulnerabilities/{id} -> Status: Fixed (is_technically_verified remains FALSE)
    Dev->>Target: Apply Object Ownership Guard (enforce_resource_ownership)
    Analyst->>Runner: POST /vulnerabilities/{id}/retest
    Runner->>Target: Re-execute TRAIN-BOLA-001 over HTTP
    Target-->>Runner: HTTP 403 Forbidden (Control Enforced)
    Runner->>VulnDB: Transition Finding -> VERIFIED (is_technically_verified = TRUE)
    Runner->>VulnDB: Append Immutable AUTOMATED_RETEST Verification Log
```

## 3. Sensitive Data Sanitization Boundary

Every security event payload (`metadata_json`), scanner execution evidence (`evidence_json`), and exported PDF assessment report passes through `app/utils/sanitizer.py`:
- Keys matching `password`, `token`, `secret`, `authorization`, `cookie`, `set-cookie`, `csrf`, `otp`, or `api_key` are recursively replaced with `"[REDACTED]"`.
- Raw `Bearer <jwt>` strings in free-form values are scrubbed prior to database commit.
