# SentinelAPI — API Security Testing Methodology

## 1. Core Principles
1. **Executable Control Verification (Zero Simulated Findings)**: Findings in SentinelAPI originate from real HTTP/ASGI requests executed against live routes, middlewares, authentication handlers, and database queries.
2. **Non-Destructive by Design**: Tests verify preventive security controls (HTTP `401`, `403`, `409`, `413`, `422`, defensive headers, parameterized literal search behavior, token family invalidation) without destructive mutations, data exfiltration, or service disruption.
3. **Strict Target Scope & SSRF Guardrails**:
   - By default, `validate_target_scope()` restricts execution strictly to origins listed in `ALLOWED_TEST_TARGETS` (local SentinelAPI / DemoHealth environment).
   - External targets are blocked (`HTTP 403`) unless `ALLOW_EXTERNAL_TARGETS=true` is configured by operators AND `external_scope_authorized=true` is affirmed per request.
   - Cloud metadata and link-local addresses (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`, `169.254.0.0/16`, multicast) are unconditionally rejected (`HTTP 400`).

## 2. Dual Transport Architecture
- **Self-Assessment Mode (`ASGITransport`)**: When assessing the local platform origin, `httpx.AsyncClient` mounts `httpx.ASGITransport(app=fastapi_app)`, executing the full HTTP ASGI middleware and routing stack deterministically without requiring hairpin loopback sockets that could starve single-worker containers.
- **Authorized External Mode (`AsyncHTTPTransport`)**: When assessing an authorized external API container or service, `httpx.AsyncClient` dispatches network HTTP requests governed by `scanner_request_timeout_seconds`.
- **Optional OWASP ZAP Daemon Bridge**: SentinelAPI can query a companion headless OWASP ZAP container (`docker compose --profile zap up -d`) or run `infra/scripts/zap-baseline.sh` against `/openapi.json` for passive OpenAPI baseline checks.

## 3. Official CVSS v3.1 Mathematical Scoring
Rather than assigning arbitrary or estimated CVSS numbers, every registered test defines an explicit CVSS v3.1 Base Vector string (e.g., `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`), and `calculate_cvss_v31_base_score()` computes the exact score using the FIRST.org v3.1 Impact, Exploitability, and `Roundup` equations.
