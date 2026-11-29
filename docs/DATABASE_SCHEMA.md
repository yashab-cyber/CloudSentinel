# Database Schema Documentation

CloudSentinel uses a normalized PostgreSQL 16+ relational schema defined in `backend/app/db/models.py` (38 tables) and managed via Alembic (`backend/alembic/versions/20261130_0001_initial_schema.py`).

> **Zero-Dependency SQLite Fallback**: When PostgreSQL is not running or unavailable and `DB_FALLBACK_TO_SQLITE=true` (default), CloudSentinel automatically falls back to SQLite (`sqlite+aiosqlite` at `SQLITE_DATABASE_PATH=./data/cloudsentinel.db`) with `PRAGMA foreign_keys=ON`, WAL journaling, dialect-portable `JSON_TYPE`, `TSVECTOR_TYPE`, and `UTCDateTime` types, and automatic schema initialization on startup. You can also configure SQLite directly via `DATABASE_URL=sqlite+aiosqlite:///./data/cloudsentinel.db`.

---

## 1. Entity Relationship Overview

```mermaid
erDiagram
    organizations ||--o{ organization_members : contains
    users ||--o{ organization_members : belongs_to
    roles ||--o{ organization_members : assigns
    organizations ||--|| organization_settings : configures
    organizations ||--o{ cloud_accounts : owns
    cloud_accounts ||--o{ cloud_credentials : stores_encrypted
    cloud_accounts ||--o{ cloud_resources : discovers
    cloud_resources ||--o{ resource_snapshots : versions
    cloud_resources ||--o{ resource_relationships : links
    cloud_resources ||--o{ findings : triggers
    findings ||--o{ finding_evidence : captures
    cloud_accounts ||--o{ cloud_events : emits
    incidents ||--o{ incident_findings : correlates
    incidents ||--o{ incident_timeline : sequences
    incidents ||--o{ investigation_notes : records
    incidents ||--o{ ai_investigations : informs
    findings ||--o{ remediation_actions : resolves
    remediation_actions ||--o{ remediation_approvals : requires
```

---

## 2. Table Domains & Responsibilities

### Identity, Multi-Tenancy & RBAC
- `users`: UUID primary key, email (unique), `bcrypt` password hash, `email_verified`, `mfa_enabled`, `mfa_secret_encrypted`, `recovery_codes_hash`, `last_login_at`.
- `organizations`: UUID primary key, `name`, `slug` (unique), `plan_tier`, `is_active`.
- `roles`, `permissions`, `role_permissions`: Normalized 5-role system (`Organization Owner`, `Security Administrator`, `Security Analyst`, `Auditor`, `Viewer`) and 28 fine-grained permissions.
- `organization_members`: Scopes `user_id` + `role_id` to `organization_id` (`unique(organization_id, user_id)`).
- `user_sessions`: Tracks rotating refresh token SHA-256 hashes, client IP, user-agent, `expires_at`, and `revoked_at`.
- `auth_tokens`: Hashed single-use email verification and password reset tokens with expiration.
- `organization_settings`: Retention days (`events`, `snapshots`, `audit`), AI provider/model/endpoint/encrypted API key, `require_mfa`, `allow_write_remediation`, `dual_control_emergency_remediation`, `scoring_weights_json`, `oidc_config_json`.

### Cloud Accounts & Asset Discovery
- `cloud_accounts`: Tenant cloud connections (`provider`, `account_identifier`, `auth_mode`, `access_mode`, `regions`, `status`, `health_message`, `granted_permissions`, `posture_score`).
- `cloud_credentials`: AES-256-GCM encrypted credential envelopes (`encrypted_payload`, `key_version`, `is_active`, `rotated_at`, `revoked_at`). Never stores plaintext credentials.
- `cloud_resources`: Normalized assets with `external_id`, `provider`, `region`, `resource_type`, `configuration`, `config_hash` (SHA-256), `is_public`, `security_status`, `risk_score`, `ownership_metadata`, `is_deleted`, and `search_vector` (`TSVECTOR`).
- `resource_relationships`: Directed dependency edges (`source_resource_id`, `target_resource_id`, `relationship_type`).
- `resource_snapshots`: Historical asset configurations and JSON field diffs (`diff_summary`) per discovery change.

### Detection, Findings & Evidence
- `security_rules`: Built-in and tenant-custom rules (`evaluation_mode`: `builtin`, `ast`, `rego`; `condition_ast`, `rego_policy`, `standards_mappings`).
- `rule_executions`: Historical pass/fail/error evaluation outcomes per scan run.
- `findings`: Deduplicated by `(cloud_account_id, fingerprint)` with `severity`, `status`, `risk_score`, `scoring_breakdown`, `remediation_instructions`, `remediation_action_type`, `standards_mappings`, and `search_vector`.
- `finding_evidence`: Raw configuration proof attached to findings.

### Threat Monitoring, Threat Intel & Incidents
- `cloud_events`: Normalized cloud audit logs (`event_dedup_key` unique per account, `action`, `actor_id`, `source_ip`, `geo_*`, `bytes_transferred`, `is_anomalous`, `anomaly_score`, `anomaly_reasons`, `threat_intel_matches`, `search_vector`).
- `threat_feeds` & `threat_indicators`: STIX 2.1 / JSON / CSV feeds (with encrypted auth headers) and IOCs with `confidence`, `severity`, `expires_at`, `source_name`, and `is_false_positive`.
- `incidents`, `incident_findings`, `incident_links`, `incident_timeline`, `investigation_notes`: Correlated security incidents deduplicated via `correlation_key`, supporting assignment, linking, resolution history, and analyst notes.
- `ai_investigations`: Audited AI questions, `context_hash`, `provider`, `model`, `fallback_used`, `confirmed_observations`, `suspected_threats`, `ai_hypotheses`, and `citations`.

### Compliance, Remediation & Operations
- `compliance_frameworks`, `compliance_controls`, `compliance_assessments`: Framework definitions, rule-to-control mappings, and historical technical posture scores.
- `remediation_actions` & `remediation_approvals`: Controlled change plans (`before_state`, `proposed_after_state`, `after_state`, `provider_confirmation`, `dry_run`, `status`) and explicit approval records.
- `notifications` & `notification_deliveries`: Encrypted channel configs, suppression windows, retry scheduling (`next_retry_at`), and delivery logs.
- `audit_logs`: Tamper-evident SHA-256 hash-chained (`prev_hash` -> `entry_hash`) audit records.
- `reports`, `scheduled_scans`, `integrations`: Report metadata + object keys, Celery Beat cron jobs, and external connector configs.

---

## 3. PostgreSQL Full-Text Search & Indexes

`20261130_0001_initial_schema.py` installs GIN indexes and PL/pgSQL `BEFORE INSERT OR UPDATE` triggers (`cloudsentinel_update_*_tsv()`) on:
- `cloud_resources` (`ix_cloud_resources_fts`)
- `findings` (`ix_findings_fts`)
- `cloud_events` (`ix_cloud_events_fts`)
- `incidents` (`ix_incidents_fts`)

`UnifiedSearchService` uses PostgreSQL `websearch_to_tsquery` when running against PostgreSQL and gracefully falls back to parameterized `ILIKE` filters for SQLite test runs.
