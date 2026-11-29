# REST API Reference

CloudSentinel exposes a versioned JSON REST API under `/api/v1` with interactive OpenAPI 3.1 documentation at `/api/v1/docs`, ReDoc at `/api/v1/redoc`, and schema JSON at `/api/v1/openapi.json`.

---

## 1. Authentication, Headers & Rate Limiting

- **Authorization Header**: `Authorization: Bearer <access_token>` (except public auth endpoints).
- **Content Size Limit**: Requests exceeding `MAX_REQUEST_BYTES` (`2 MiB`) receive HTTP `413`.
- **Rate Limit Headers**: Responses include `X-RateLimit-Limit` and `X-RateLimit-Remaining`. Exceeding limits returns HTTP `429` with `Retry-After`.
- **Request Tracing**: Every response echoes `X-Request-ID`.
- **Tenant Isolation**: Every tenant-scoped endpoint derives `organization_id` exclusively from the validated JWT & active `OrganizationMember` lookup — client-supplied organization IDs cannot cross tenant boundaries.

---

## 2. Endpoint Reference (`/api/v1`)

### Authentication (`/auth`)
| Method & Path | Description | Auth / Permission |
| :--- | :--- | :--- |
| `POST /auth/register` | Register user + new isolated organization (seeds RBAC & default settings) | Public |
| `POST /auth/login` | Email/password (+ optional TOTP `mfa_code`) login; issues rotating JWT pair | Public (returns `403` + `X-MFA-Required: true` if MFA code missing) |
| `POST /auth/refresh` | Rotate refresh token and issue fresh access token | Public (valid refresh JWT) |
| `POST /auth/logout` | Revoke current session and audit logout | Authenticated |
| `POST /auth/verify-email` | Confirm email verification token | Public |
| `POST /auth/password-reset/request` | Issue password reset token | Public |
| `POST /auth/password-reset/confirm` | Complete password reset and revoke active sessions | Public |
| `POST /auth/mfa/setup` | Generate RFC 6238 TOTP secret, `otpauth://` URI, and recovery codes | Authenticated |
| `POST /auth/mfa/enable` | Verify TOTP code and enable MFA on user account | Authenticated |
| `GET /auth/me` | Return current user, organization, and active RBAC role | Authenticated |
| `GET /auth/oidc/authorize-url` | Build OIDC authorization redirect URL when configured | Public |

### Organizations (`/organizations`)
| Method & Path | Description | Permission |
| :--- | :--- | :--- |
| `GET /organizations/members` | List members, roles, MFA status, last login | `org:read` |
| `POST /organizations/members` | Add user to organization with RBAC role | `org:manage` |
| `PATCH /organizations/members/{member_id}` | Update organization member role | `org:manage` |
| `GET /organizations/sessions` | List current user's active & revoked sessions | `org:read` |

### Dashboard (`/dashboard`)
| Method & Path | Description | Permission |
| :--- | :--- | :--- |
| `GET /dashboard/overview` | Live posture score, KPI counts, provider posture, region risk, 14-day trends, recent events | `assets:read` |

### Cloud Accounts (`/cloud-accounts`)
| Method & Path | Description | Permission |
| :--- | :--- | :--- |
| `GET /cloud-accounts` | List connected accounts (supports `?provider=`) | `cloud:read` |
| `POST /cloud-accounts` | Validate credential policy (rejects root), encrypt at rest, create account | `cloud:write` |
| `GET /cloud-accounts/{account_id}` | Retrieve cloud account metadata (never returns secrets) | `cloud:read` |
| `POST /cloud-accounts/{account_id}/validate` | Live connection & permission health check via provider adapter | `cloud:write` |
| `POST /cloud-accounts/{account_id}/scan` | Run discovery, event ingestion, detection, correlation (`?async_mode=true` queues Celery task) | `cloud:scan` |
| `POST /cloud-accounts/{account_id}/rotate-credentials` | Rotate & re-encrypt cloud credentials, revoking prior active version | `cloud:write` |
| `POST /cloud-accounts/{account_id}/revoke` | Immediately revoke active cloud credentials | `cloud:write` |
| `DELETE /cloud-accounts/{account_id}` | Delete cloud account and cascade associated credentials | `cloud:write` |

### Assets (`/assets`)
| Method & Path | Description | Permission |
| :--- | :--- | :--- |
| `GET /assets` | Paginated, filtered (`provider`, `resource_type`, `region`, `security_status`, `is_public`, `search`), sorted asset inventory | `assets:read` |
| `GET /assets/{asset_id}` | Asset detail with normalized config, findings, and `ResourceRelationship` edges | `assets:read` |
| `GET /assets/{asset_id}/history` | Historical `ResourceSnapshot` configurations and JSON diffs | `assets:read` |

### Findings & Detection Rules (`/findings`, `/rules`)
| Method & Path | Description | Permission |
| :--- | :--- | :--- |
| `GET /findings` | Paginated findings (`severity`, `status`, `provider`, `risk_category`, `search`) sorted by risk score | `findings:read` |
| `GET /findings/{finding_id}` | Detailed finding including `scoring_breakdown` & `standards_mappings` | `findings:read` |
| `PATCH /findings/{finding_id}` | Update status (`open`, `resolved`, `suppressed`, `false_positive`) | `findings:write` |
| `GET /findings/{finding_id}/evidence` | Retrieve stored configuration evidence payloads | `findings:read` |
| `GET /rules` | List 35 built-in rules plus organization custom AST/Rego rules | `rules:read` |
| `POST /rules` | Create custom declarative AST or OPA/Rego rule without code changes | `rules:write` |

### Threats, Events & Incidents (`/threats`, `/events`, `/incidents`)
| Method & Path | Description | Permission |
| :--- | :--- | :--- |
| `GET /threats` | List anomalous events above `min_score` | `threats:read` |
| `GET /threats/{event_id}` | Full normalized event telemetry, IOC matches, and metadata | `threats:read` |
| `GET /events` | Filterable event explorer (`provider`, `actor_id`, `source_ip`, `event_type`, `start_time`, `end_time`, `anomalous_only`) | `threats:read` |
| `POST /events/ingest` | Batch ingest normalized cloud events, score anomalies, and correlate incidents | `threats:write` |
| `GET /incidents` | List correlated or manually created incidents (`status`, `severity`) | `incidents:read` |
| `POST /incidents` | Create incident manually and link findings | `incidents:write` |
| `GET /incidents/{incident_id}` | Full case detail: timeline, notes, linked incidents, related findings, resolution history | `incidents:read` |
| `PATCH /incidents/{incident_id}` | Transition lifecycle status, assign analyst, or mark false positive (requires reason) | `incidents:write` |
| `POST /incidents/{incident_id}/notes` | Append analyst investigation note & timeline entry | `incidents:write` |
| `POST /incidents/{incident_id}/link` | Link two related incidents | `incidents:write` |
| `POST /incidents/{incident_id}/export` | Generate PDF/CSV incident investigation report | `reports:write` |

### AI Investigation & Threat Intelligence (`/investigations`, `/threat-intel`)
| Method & Path | Description | Permission |
| :--- | :--- | :--- |
| `GET /investigations` | List AI investigation audit history | `incidents:read` |
| `POST /investigations` | Execute evidence-grounded investigation against incident/finding/resource | `investigations:run` |
| `GET /investigations/{id}` | Retrieve full grounded investigation output & citations | `incidents:read` |
| `GET/POST /threat-intel/feeds` | List or register external IOC feeds (SSRF-validated URLs, encrypted auth headers) | `threats:read/write` |
| `POST /threat-intel/feeds/{id}/sync` | Fetch & parse STIX 2.1 / JSON / CSV indicators into tenant IOC table | `threats:write` |
| `GET/POST /threat-intel/indicators` | List or manually create IOCs with source attribution & TTL | `threats:read/write` |
| `PATCH /threat-intel/indicators/{id}` | Toggle false-positive suppression on an indicator | `threats:write` |

### Compliance & Remediation (`/compliance`, `/remediations`)
| Method & Path | Description | Permission |
| :--- | :--- | :--- |
| `GET /compliance/frameworks` | List 7 seeded security frameworks | `compliance:read` |
| `POST /compliance/assess` | Compute technical control status & score for a framework | `compliance:assess` |
| `GET /compliance/assessments` | List historical compliance assessments | `compliance:read` |
| `GET /remediations` | List proposed, approved, executed, and rolled-back remediations | `remediations:read` |
| `POST /remediations` | Propose remediation & compute before/after diff without mutating cloud state | `remediations:propose` |
| `POST /remediations/{id}/approve` | Record approval/rejection (dual-control enforced for emergency actions) | `remediations:approve` |
| `POST /remediations/{id}/execute` | Execute dry-run or live provider-verified remediation | `remediations:execute` |
| `POST /remediations/{id}/rollback` | Roll back live-executed remediation to captured `before_state` | `remediations:execute` |

### Operations (`/notifications`, `/reports`, `/audit-logs`, `/integrations`, `/schedules`, `/search`, `/settings`)
| Method & Path | Description | Permission |
| :--- | :--- | :--- |
| `GET/POST /notifications` | List or add encrypted Email/Slack/Teams/Webhook channels | `notifications:read/write` |
| `GET /notifications/deliveries` | View notification delivery status, attempts, and error telemetry | `notifications:read` |
| `GET/POST /reports` | List or generate real-data PDF/CSV security reports | `reports:read/write` |
| `GET /reports/{id}/download` | Download generated report artifact from object storage | `reports:read` |
| `GET /audit-logs` | Query tamper-evident SHA-256 hash-chained audit logs | `audit:read` |
| `GET/POST /integrations` | Manage SIEM, ticketing, OIDC, AI, OPA, and object storage connectors | `integrations:read/write` |
| `GET/POST /schedules` | Configure recurring scan, report, or feed-sync schedules | `integrations:read/write` |
| `GET /search` | Unified PostgreSQL GIN full-text & telemetry search across assets, findings, incidents, events | `assets:read` |
| `GET/PATCH /settings` | View or update retention, AI provider, MFA policy, scoring weights, and remediation guardrails | `org:read` / `org:manage` |
