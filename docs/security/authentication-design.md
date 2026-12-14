# SentinelAPI — Authentication & Session Security Design

## 1. Password & Credential Storage (`Argon2id`)
- **Why Argon2id**: Unlike fast hashes or PBKDF2/bcrypt with lower memory hardness, **Argon2id** (winner of the Password Hashing Competition and OWASP's primary recommendation) combines data-independent memory access (side-channel resistance) with data-dependent memory access (GPU/ASIC cracking resistance).
- **Parameters**: `Type.ID`, `memory_cost = 65536` (64 MiB), `time_cost = 2`, `parallelism = 2`, `salt_len = 16`, `hash_len = 32`.
- **Constant-Time Enumeration Defense**: When a login attempt references a nonexistent email or username, `authenticate_user()` executes `verify_dummy_secret()` against a precomputed Argon2id hash and returns the identical `"Invalid authentication credentials."` HTTP 401 message, eliminating timing-based and message-based account enumeration.

## 2. Dual-Token Architecture & Refresh Token Family Rotation
- **Short-Lived Access JWTs (`15 minutes`)**:
  - Signed with `HS256` using a 32+ byte CSPRNG secret (`JWT_SECRET_KEY`).
  - JOSE header `alg` is explicitly checked against `settings.jwt_algorithm` prior to payload verification to prevent `alg: none` and algorithm confusion attacks.
  - Required claims: `sub`, `role`, `jti`, `typ` (`"access"`), `iss` (`"SentinelAPI"`), `aud` (`"sentinelapi-api"`), `iat`, `nbf`, `exp`.
  - Immediate revocation on logout is backed by Redis JTI blocklisting (`revoked_jti:<jti>`) for the remainder of the token's 15-minute lifetime.
- **Structured Argon2id-Hashed Refresh Tokens (`<session_id>.<secret_part>`)**:
  - **Why structured tokens**: Pure random tokens hashed with Argon2id cannot be looked up directly by hash because Argon2id uses a unique per-hash salt. Splitting the token into a UUID `session_id` (primary key lookup in $O(1)$) and a 256-bit CSPRNG `secret_part` (verified against `RefreshTokenSession.token_hash` via Argon2id) ensures **zero plaintext refresh tokens exist in PostgreSQL** while keeping verification constant-time and fast.
  - **Automatic Reuse Detection & Family Revocation**: Every refresh session belongs to a `token_family_id`. Rotating a refresh token marks the parent session `is_revoked=True` and records `replaced_by_id`. If an attacker (or victim after theft) replays an already-rotated refresh token, SentinelAPI detects the replay, immediately revokes **every session in that `token_family_id`**, emits a `Critical` `AUTH_TOKEN_REUSE_DETECTED` event (`DET-TOKEN-005`), and forces re-authentication.

## 3. Cookie Transport & Session-Bound HMAC CSRF Protection
- Refresh tokens are delivered both in JSON (for API/CLI test runners) and in an `HttpOnly`, `SameSite=Lax`, path-scoped (`/api/v1/auth`) cookie (`Secure=True` enforced in production).
- Whenever a refresh request relies on the cookie rather than an explicit JSON token body, SentinelAPI enforces double-submit + session-bound HMAC-SHA256 CSRF verification comparing the `X-CSRF-Token` header against the `sentinel_csrf` cookie and recomputing `HMAC(CSRF_SECRET_KEY, session_id + ":" + nonce)` via `hmac.compare_digest`.

## 4. TOTP Multi-Factor Authentication (RFC 6238)
- Provisioned secrets (`160-bit` CSPRNG Base32 via `pyotp`) are encrypted at rest using **Fernet** (`AES-128-CBC + HMAC-SHA256`) keyed from `MFA_ENCRYPTION_KEY`.
- Interactive login for MFA-enabled users returns a `5-minute` single-purpose JWT (`typ="mfa_challenge"`, `aud="sentinelapi-mfa"`) that is rejected by all standard API endpoints (`expected_type="access"`).
- Verified 6-digit OTP codes are cached in Redis (`totp_replay:<user_id>:<code>`, `90s` TTL) to prevent RFC 6238 same-window OTP replay attacks.
