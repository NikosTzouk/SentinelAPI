# SentinelAPI — Authorization & Access Control Design

## 1. Role-Based Access Control (RBAC) Matrix

All authorization decisions are enforced server-side in FastAPI dependencies (`app/security/rbac.py`). Frontend visibility toggles are strictly ergonomic and never trusted as security boundaries.

| Capability / Domain Action | Administrator | Security Analyst | Developer | Viewer |
|---|:---:|:---:|:---:|:---:|
| Read Overview, Endpoint Catalog & Reports History | Yes | Yes | Yes | Yes |
| Read Vulnerability Findings & Test Run History | Yes | Yes | Yes | Yes |
| Read Security Event Stream & Correlation Rules | Yes | Yes | Yes | **No (`403`)** |
| Update Finding Progress (`In Progress` / `Fixed`) | Yes | Yes | Yes | **No (`403`)** |
| Execute API Security Test Suites | Yes | Yes | **No (`403`)** | **No (`403`)** |
| Run Automated Remediation Verification Retests | Yes | Yes | **No (`403`)** | **No (`403`)** |
| Log Manual Findings / Mark `Accepted Risk` | Yes | Yes | **No (`403`)** | **No (`403`)** |
| Generate & Download PDF Security Reports | Yes | Yes | **No (`403`)** | **No (`403`)** |
| Manage Users, Roles & Runtime Security Config | Yes | **No (`403`)** | **No (`403`)** | **No (`403`)** |
| DemoHealth Clinical Records (`PatientRecord`) | All (Oversight) | Own / Assigned | Own Only | Own Only |

## 2. Broken Object Level Authorization (BOLA / IDOR) Defense
- Every DemoHealth `PatientRecord` and `Appointment` carries a non-nullable `owner_user_id` foreign key (and optional `assigned_clinician_id`).
- Collection endpoints (`GET /api/v1/patients`, `GET /api/v1/appointments`) filter SQL queries directly by `current_user.id` for non-administrators.
- Single-resource endpoints (`GET/PATCH /api/v1/patients/{patient_id}`, `PATCH /api/v1/appointments/{appointment_id}/status`) invoke `enforce_resource_ownership()`.
- Cross-resource write operations (`POST /api/v1/appointments` referencing `patient_id`) also verify ownership of the referenced foreign key prior to insertion (`LOGIC-002`).
- Every failed BOLA check emits a `High` severity `AUTHZ_VIOLATION` event and feeds correlation rule `DET-AUTHZ-002`.

## 3. Broken Function Level Authorization (BFLA) & Mass Assignment Defense
- Administrative and operational endpoints declare `Depends(require_roles(...))` explicitly on the route signature.
- Every Pydantic request model sets `model_config = ConfigDict(extra="forbid")`. Attempting to inject `role`, `is_active`, `mfa_enabled`, or `is_technically_verified` into registration or profile update requests immediately fails validation with `HTTP 422 Unprocessable Entity`.
