# SentinelAPI — Engineering TODO Checklist

## Completed Milestones
- [x] Phase 1 — Architecture, Docker Compose, hardened Dockerfiles, Alembic migrations, and environment config
- [x] Phase 2 — Argon2id authentication, rotating refresh token families, CSRF, TOTP MFA, lockout, and 4-role RBAC
- [x] Phase 3 — DemoHealth synthetic clinical API, isolated local training fixture, and 19-test Security Testing Engine
- [x] Phase 4 — Vulnerability management, official FIRST.org CVSS v3.1 scoring, and automated remediation verification
- [x] Phase 5 — Security event collection, recursive secret sanitization, 5 correlation rules, and Redis rate limiting
- [x] Phase 6 — React + TypeScript dark cybersecurity console across all 8 required navigation views
- [x] Phase 7 — ReportLab vector PDF assessment reporting and end-to-end live browser verification
- [x] Phase 8 — Automated tests (`pytest` 16/16, `vitest` 5/5), `ruff`, `mypy`, `bandit`, `pip-audit`, `eslint`, `prettier`, and GitHub Actions CI/CD
- [x] Phase 9 — Complete `README.md` with live screenshot + 10 architecture, threat model, testing, and ADR documents

## Future Release Enhancements (Post-v1.0 Roadmap)
- [ ] Add distributed background job queue (Arq / Celery over Redis) for scheduled cron assessments
- [ ] Add asymmetric `EdDSA` / `RS256` JWT signing key rotation and JWKS discovery endpoint
- [ ] Add OpenAPI 3.1 specification importer to auto-generate schema fuzzing test cases for external microservices
- [ ] Integrate transactional SMTP provider adapter for production password-reset email delivery
