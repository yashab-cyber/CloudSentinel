# Contributing Guidelines

We welcome contributions that strengthen CloudSentinel's multi-cloud coverage, detection accuracy, threat correlation, and operational security.

---

## 1. Branching & Commit Workflow

1. Branch from `main` using clear prefixes:
   - `feat/<short-description>` — new capabilities, cloud services, or rules
   - `fix/<short-description>` — bug fixes
   - `sec/<short-description>` — security hardening improvements
   - `docs/<short-description>` — documentation updates
2. Keep pull requests focused, small, and accompanied by tests and documentation updates.

---

## 2. Architectural & Security Rules

1. **Cloud Adapter Boundary**: Keep cloud SDK / REST API code strictly inside `backend/app/adapters/cloud/` implementing `CloudProviderAdapter`. Never import `boto3` or provider HTTP calls directly inside detection rules or API routers.
2. **Backend Enforcement**: Enforce `require_permission(...)` and `organization_id` tenant scoping on every protected endpoint. Never trust client-supplied tenant IDs or frontend-only role checks.
3. **SSRF Safety**: All external HTTP calls (webhooks, threat feeds, AI endpoints, OIDC) must pass through `backend/app/core/ssrf.py`.
4. **Credential Hygiene**: Never commit `.env` files, API keys, certificates, or real cloud credentials. Never log secrets or return decrypted payloads in API responses.
5. **AI Safety**: Keep AI investigation read-only, sanitize sensitive fields, wrap untrusted telemetry in `<untrusted_cloud_data>`, and preserve deterministic fallback behavior.
6. **Remediation Safety**: Maintain `read_only` defaults, explicit approvals, dry-run support, and cloud provider verification.

---

## 3. Pre-PR Verification

Before opening a pull request against `main`, confirm all checks pass:

```bash
# Backend unit, integration, security & E2E tests
cd backend && PYTHONPATH=. pytest -v --cov=app

# Frontend TypeScript check, lint & production build
cd frontend && npm run typecheck && npm run lint && npm run build

# OPA Rego policy syntax check (if policies changed)
opa check ./policies/rego
```
