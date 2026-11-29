# Troubleshooting Guide

Use this reference to diagnose common configuration, cloud integration, policy engine, and operational issues.

---

## 1. Startup & Configuration Errors

### `RuntimeError: Production deployment requires a secure JWT_SECRET_KEY` (or `CREDENTIAL_ENCRYPTION_KEY`)
- **Cause**: `APP_ENV=production` is set while default/example placeholder secrets (`dev-only` or `replace`) remain in environment variables.
- **Resolution**: Generate unique 32+ byte random values:
  ```bash
  python3 -c 'import secrets; print(secrets.token_hex(32))'
  ```

### `GET /ready` fails or returns HTTP 500
- **Cause**: PostgreSQL is unreachable and `DB_FALLBACK_TO_SQLITE=false`, credentials in `DATABASE_URL` / `DATABASE_SYNC_URL` mismatch, or Alembic migrations have not been applied.
- **Resolution**: Verify PostgreSQL connectivity and run `cd backend && alembic upgrade head`. For local environments without PostgreSQL, leave `DB_FALLBACK_TO_SQLITE=true` (default) or set `DATABASE_URL=sqlite+aiosqlite:///./data/cloudsentinel.db`.

---

## 2. Cloud Connection & Discovery Errors

### `CloudCredentialValidationError: Root account credentials or ':root' role ARNs are strictly prohibited`
- **Cause**: Attempted to connect an AWS `:root` ARN or credential payload marked `is_root=true` / user password.
- **Resolution**: Create a dedicated read-only IAM Role (AWS), Entra Service Principal / Managed Identity (Azure), or Service Account / Workload Identity (GCP) per [docs/CLOUD_INTEGRATIONS.md](CLOUD_INTEGRATIONS.md).

### `validate_connection` returns `insufficient_permissions` or `unreachable`
- **AWS**: Confirm the target role trust policy allows `sts:AssumeRole` from CloudSentinel's worker identity with matching `ExternalId`, and has `SecurityAudit` attached.
- **Azure**: Confirm `tenant_id`, `client_id`, `client_secret`, and `subscription_id` are accurate and the principal holds `Reader` + `Security Reader`.
- **GCP**: Confirm the Service Account JSON `private_key`, `client_email`, and project IAM bindings (`roles/iam.securityReviewer`, `roles/viewer`, `roles/logging.viewer`).

---

## 3. Remediation & Policy Issues

### Remediation execution returns HTTP 403 (`read-only mode`)
- **Cause**: Safety guardrails require **both** `OrganizationSettings.allow_write_remediation=true` **and** `CloudAccount.access_mode="read_write"`, plus explicit approval.
- **Resolution**: Enable `allow_write_remediation` in **Settings** (requires `Organization Owner`) and ensure the cloud account was authorized with `read_write` access mode. Use **Run Dry-Run** to test safely without modifying infrastructure.

### `Dual-control policy requires an independent approver for emergency remediations`
- **Cause**: The user who proposed an `impact_level="emergency"` remediation (or flagged `is_emergency=true`) attempted to self-approve it.
- **Resolution**: Have a second authorized `Security Administrator` or `Organization Owner` approve the remediation.

### OPA warning or fallback notice
- **Cause**: `OPA_URL` (default `http://localhost:8181`) is unreachable or timed out.
- **Behavior**: `OPAClient` logs the fallback and evaluates policies via the deterministic embedded Rego evaluator so security scans continue uninterrupted. Ensure the `opa` container is healthy if centralized Rego evaluation is required.

---

## 4. Threat Intel & Webhook SSRF Blocks

### `SSRFBlockedError` when saving a notification webhook or threat feed
- **Cause**: Outbound URL resolved to a loopback, private RFC1918, link-local, or cloud metadata IP (`169.254.169.254`), or used HTTP instead of HTTPS.
- **Resolution**: Use a public HTTPS endpoint. For local development webhook testing only, set `ALLOW_PRIVATE_WEBHOOK_URLS=true` in `.env` (never enable in production).
