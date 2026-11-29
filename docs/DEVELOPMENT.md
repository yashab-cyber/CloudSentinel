# Development Guide

This guide describes the local development workflow, testing strategy, Alembic migration lifecycle, and extension patterns for CloudSentinel.

---

## 1. Environment Templates

CloudSentinel provides separate environment templates in the repository root:
- `.env.example` — Full reference template.
- `.env.development.example` — Local development defaults.
- `.env.test.example` — Test configuration (`APP_ENV=test`, `CELERY_TASK_ALWAYS_EAGER=true`).
- `.env.production.example` — Production template (placeholders must be replaced or startup fails fast).

---

## 2. Running Tests

### Backend Test Suite
Tests are organized into four layers under `backend/tests/`:
- `tests/unit/` — Detection rules, risk scoring, threat detection & correlation, threat intel matching, AI grounding & anti-injection, remediation safety gates, compliance mapping, cryptography & TOTP.
- `tests/integration/` — Mocked AWS/Azure/GCP adapter contracts, PostgreSQL FTS & Alembic migrations, notification dispatch & PDF/CSV report generation, Celery worker tasks.
- `tests/security/` — Cross-tenant isolation, RBAC & JWT/session enforcement, SSRF & SQL injection prevention, credential leakage & HTTP security headers.
- `tests/e2e/` — Full lifecycle: registration -> cloud onboarding -> discovery -> detection -> incident correlation -> AI investigation -> remediation approval/execution -> report export.

Run the full backend test suite:
```bash
cd backend
PYTHONPATH=. pytest -v --cov=app
```

Run against a local PostgreSQL instance using the provided helper script:
```bash
bash scripts/run_local_postgres_tests.sh
```

> **Safety Rule**: Never configure real production cloud credentials in automated tests. Cloud adapter tests must use mocked SDK/HTTP transports.

### Frontend Typecheck, Lint & Build
```bash
cd frontend
npm run typecheck
npm run lint
npm run build
```

---

## 3. Database Migrations (Alembic)

ORM models live in `backend/app/db/models.py` and Alembic configuration lives in `backend/alembic.ini` and `backend/alembic/env.py`.

1. **Create a new migration** after editing `models.py`:
   ```bash
   cd backend
   alembic revision --autogenerate -m "add_new_column_or_table"
   ```
2. **Review the generated revision** under `backend/alembic/versions/`, paying attention to indexes and PostgreSQL `tsvector` triggers.
3. **Apply migrations**:
   ```bash
   alembic upgrade head
   ```
4. **Rollback the last migration**:
   ```bash
   alembic downgrade -1
   ```

---

## 4. Extending CloudSentinel

### Adding a New Cloud Provider Adapter
CloudSentinel decouples detection, scoring, and incident correlation from cloud SDKs via `CloudProviderAdapter` (`backend/app/adapters/cloud/base.py`).
1. Create `backend/app/adapters/cloud/<provider>.py` subclassing `CloudProviderAdapter`.
2. Implement `validate_credential_policy`, `validate_connection`, `discover_resources`, `collect_events`, `collect_provider_findings`, `preview_remediation`, `execute_remediation`, and `rollback_remediation`.
3. Ensure outbound HTTP requests go through `app.core.ssrf.safe_http_request()` with strict `allowed_domains` allowlists.
4. Register the adapter in `backend/app/adapters/cloud/registry.py`.
5. Add unit and mocked integration tests in `backend/tests/integration/`.

### Adding Built-in Rules vs. Custom Policies
- **Built-in Rules**: Add a `BuiltinRuleSpec` in `backend/app/engines/detection/catalog.py` with remediation instructions, standards mappings, and risk weights, plus unit tests in `backend/tests/unit/test_detection_rules.py`.
- **OPA/Rego Bundles**: Place `.rego` modules in `policies/rego/` and validate syntax with `opa check ./policies/rego`.
- **Runtime Custom Rules**: Organizations can register AST or Rego rules dynamically via `POST /api/v1/rules` or the **Security Findings -> Detection Rules** UI without modifying backend code.
