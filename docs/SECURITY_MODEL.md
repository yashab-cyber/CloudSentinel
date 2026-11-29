# Security Model

CloudSentinel is designed as a security-critical platform with defense-in-depth across authentication, multi-tenant isolation, cryptography, outbound network access, remediation safety, and audit integrity.

---

## 1. Authentication & Session Lifecycle

- **Password Hashing**: `bcrypt` (cost factor 12) via `hash_password()` and constant-time verification (`backend/app/core/security.py`).
- **Tokens & Rotation**: Short-lived signed JWT access tokens (`HS256`, default 30m) paired with rotating refresh tokens (`7d`). Refresh token digests (`SHA-256`) are persisted in `user_sessions`; refreshing rotates the session JTI and invalidates prior refresh tokens.
- **Session Revocation**: Logging out or resetting a password marks `user_sessions.revoked_at` and records revocation in Redis so access tokens for terminated sessions fail immediately.
- **MFA**: RFC 6238 TOTP (`generate_totp_secret()`, `verify_totp_code()`) with encrypted secret storage and 8 single-use hashed backup recovery codes.
- **OIDC**: Supports per-organization or global OIDC authorize URL construction (`/api/v1/auth/oidc/authorize-url`).

---

## 2. Cryptographic Envelope Encryption at Rest

`EnvelopeCrypto` (`backend/app/core/security.py`) protects:
- Cloud credentials (`cloud_credentials.encrypted_payload`)
- Notification webhook URLs & HMAC signing secrets (`notifications.encrypted_config`)
- Threat feed authorization headers (`threat_feeds.auth_header_encrypted`)
- Organization AI API keys (`organization_settings.encrypted_ai_api_key`)
- Integration secrets (`integrations.encrypted_secrets`)
- User TOTP secrets (`users.mfa_secret_encrypted`)

**Mechanism**:
- Key derivation: `HKDF-SHA256` deriving 256-bit keys per `CREDENTIAL_KEY_VERSION` (`v1`, supporting fallback to `PREVIOUS_CREDENTIAL_ENCRYPTION_KEY` for zero-downtime key rotation).
- Cipher: `AES-256-GCM` with random 96-bit nonce and Associated Authenticated Data (`AAD=str(organization_id)`), binding encrypted blobs cryptographically to their owning tenant.

---

## 3. Multi-Tenant Isolation & RBAC Matrix

Every tenant-owned model stores `organization_id`. All API routes resolve `AuthContext` (`backend/app/api/deps.py`) from the verified JWT + active `OrganizationMember` + `Role`, enforce `require_permission("<perm>")` on the backend, and scope all SQL queries to `ctx.organization_id`.

| Role | Scope Summary |
| :--- | :--- |
| **Organization Owner** | Full administrative access (`org:manage`, members, settings, integrations, remediation, all read/write permissions). |
| **Security Administrator** | Cloud onboarding, scans, rules, findings, threats, incidents, AI investigation, compliance, notifications, reports, remediation propose/approve/execute, audit read. Cannot modify org members or global org settings (`org:manage`). |
| **Security Analyst** | Run scans, view assets/rules/audit-read-restricted, triage findings, manage threat intel & incidents, run AI investigations, propose remediations (cannot approve/execute live remediations), assess compliance, generate reports. |
| **Auditor** | Read-only access across clouds, assets, rules, findings, threats, incidents, remediations, compliance, notifications, reports, integrations, and `audit:read`. |
| **Viewer** | Read-only access to dashboards, clouds, assets, rules, findings, threats, incidents, compliance, and reports (no `audit:read` or mutations). |

---

## 4. Network, Injection & SSRF Controls

- **SSRF Protection (`backend/app/core/ssrf.py`)**: `validate_outbound_url()` and `safe_http_request()` validate URL scheme (`https` default), forbid embedded userinfo credentials, resolve host DNS, block loopback, RFC1918 private, link-local, cloud metadata (`169.254.169.254`), multicast, and reserved IPs, and disable automatic HTTP redirects.
- **SQL Injection Defense**: Parameterized SQLAlchemy ORM queries everywhere; no raw string-interpolated SQL.
- **HTTP Hardening**: `SecurityHeadersMiddleware` applies `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, 2 MiB max payload size, and Redis sliding-window rate limits.
- **Log Secret Redaction**: `SecretRedactionFilter` (`backend/app/core/logging.py`) masks sensitive fields and bearer/AWS keys from structured logs.

---

## 5. Tamper-Evident Audit Chain

`record_audit_event()` (`backend/app/services/audit_service.py`) chains `audit_logs` per organization using `SHA-256(prev_hash | organization_id | actor | action | resource_type | resource_id | status | details | timestamp)` so retroactive log tampering breaks chain verification.
