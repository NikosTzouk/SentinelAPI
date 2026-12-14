# SentinelAPI — Registered Security Test Cases Catalog

SentinelAPI ships with **19 executable API security test cases** across 5 modules in `backend/app/scanners/registry.py`.

| Test ID | Category | Target Endpoint | Method | OWASP 2023 | CWE | CVSS v3.1 | Control Verified |
|---|---|---|---|---|---|---:|---|
| `AUTH-001` | Authentication | `/api/v1/patients` | `GET` | API2:2023 | CWE-306 | 7.5 | Rejects missing Bearer credentials (`HTTP 401`). |
| `AUTH-002` | Authentication | `/api/v1/users/me` | `GET` | API2:2023 | CWE-347 | 9.1 | Rejects tampered JWT signature bytes (`HTTP 401`). |
| `AUTH-003` | Authentication | `/api/v1/users/me` | `GET` | API2:2023 | CWE-613 | 7.1 | Rejects expired access tokens (`exp` in past -> `HTTP 401`). |
| `AUTH-004` | Authentication | `/api/v1/users/me` | `GET` | API2:2023 | CWE-327 | 9.1 | Rejects unsigned `alg: none` JWT downgrade (`HTTP 401`). |
| `AUTH-005` | Authentication | `/api/v1/auth/refresh` | `POST` | API2:2023 | CWE-294 | 7.4 | Rotates refresh token and revokes entire family on replay (`HTTP 401`). |
| `AUTHZ-001` | Authorization | `/api/v1/patients/{id}` | `GET` | API1:2023 | CWE-639 | 6.5 | Enforces BOLA object ownership across users (`HTTP 403`). |
| `AUTHZ-002` | Authorization | `/api/v1/admin/users` | `GET` | API5:2023 | CWE-285 | 7.1 | Enforces BFLA role restriction on admin routes (`HTTP 403`). |
| `AUTHZ-003` | Authorization | `/api/v1/users/me` | `PATCH` | API3:2023 | CWE-915 | 8.8 | Blocks mass-assignment `role` injection (`HTTP 422`). |
| `TRAIN-BOLA-001` | Authorization | `/api/v1/training/bola-fixture/patients/{id}` | `GET` | API1:2023 | CWE-639 | 6.5 | Verifies isolated training fixture (`SKIPPED` when disabled, `FAIL` when unpatched, `PASS` when patched). |
| `INPUT-001` | Input Validation | `/api/v1/patients?search=` | `GET` | API8:2023 | CWE-89 | 9.8 | Verifies parameterized SQL resistance against tautology probe. |
| `INPUT-002` | Input Validation | `/api/v1/patients` | `POST` | API8:2023 | CWE-20 | 6.5 | Rejects NoSQL-style operator dicts `{"$ne": null}` & invalid formats (`HTTP 422`). |
| `INPUT-003` | Input Validation | `/api/v1/patients` | `POST` | API8:2023 | CWE-79 | 6.1 | Enforces JSON 422 + `X-Content-Type-Options: nosniff` on malformed `<script>` input. |
| `INPUT-004` | Input Validation | `/api/v1/patients` | `POST` | API4:2023 | CWE-770 | 5.3 | Rejects oversized request bodies `>256 KB` (`HTTP 413`). |
| `CONF-001` | API Configuration | `/api/v1/health` | `GET` | API8:2023 | CWE-693 | 5.4 | Audits CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy, and no-store headers. |
| `CONF-002` | API Configuration | `/api/v1/patients` | `OPTIONS` | API8:2023 | CWE-942 | 6.5 | Ensures untrusted `Origin` headers are not reflected in CORS responses. |
| `CONF-003` | API Configuration | `/api/v1/health` | `GET` | API4:2023 | CWE-799 | 5.3 | Confirms active Redis rate-limiting policy headers (`X-RateLimit-*`). |
| `CONF-004` | API Configuration | `/api/v1/patients/{id}` | `GET` | API8:2023 | CWE-209 | 5.3 | Confirms error payloads include `request_id` and leak zero stack traces. |
| `LOGIC-001` | Business Logic | `/api/v1/appointments/{id}/status` | `PATCH` | API6:2023 | CWE-840 | 7.5 | Prevents illegal state jump `SCHEDULED -> COMPLETED` (`HTTP 409`). |
| `LOGIC-002` | Business Logic | `/api/v1/appointments` | `POST` | API1:2023 | CWE-639 | 7.1 | Blocks creating appointments referencing another user's `patient_id` (`HTTP 403`). |
