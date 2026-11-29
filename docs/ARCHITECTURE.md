# Architecture Documentation

CloudSentinel is designed as a modular, horizontally scalable, multi-tenant Cloud Security Posture Management (CSPM) and Cloud Threat Detection platform.

---

## 1. High-Level System Layers

```mermaid
flowchart TB
    subgraph Client["Presentation Tier"]
        WEB["Next.js 15 App Router (TypeScript / Tailwind / Recharts / TanStack Query)"]
    end

    subgraph Edge["Edge & Gateway"]
        NGX["Nginx Reverse Proxy (Rate Limiting, 2 MiB Body Limit, Security Headers)"]
    end

    subgraph App["Application Tier (FastAPI + Gunicorn/Uvicorn)"]
        MW["SecurityHeadersMiddleware + RateLimitMiddleware + CORS"]
        AUTH["Auth & 5-Role RBAC Dependency Layer"]
        ROUTERS["Versioned REST Routers (/api/v1)"]
        ENGINES["Security Engines (Discovery, Detection, Scoring, Threat, Intel, Correlation, AI, Compliance, Remediation, Reporting)"]
        ADAPTERS["CloudProviderAdapter Registry (AWS / Azure / GCP)"]
    end

    subgraph Async["Distributed Background Processing"]
        BEAT["Celery Beat Scheduler"]
        WORKER["Celery Workers (default, scans, notifications, reports, dlq)"]
    end

    subgraph Data["Persistence & Policy"]
        PG["PostgreSQL 16+ (38 Tables, GIN FTS Triggers)"]
        REDIS["Redis 7+ (Cache, Rate Limits, Token Revocation, Broker)"]
        OBJ["Object Storage (S3 / MinIO / Local Filesystem)"]
        OPA["Open Policy Agent (:8181) + Embedded Rego Fallback"]
    end

    subgraph Obs["Observability"]
        PROM["Prometheus (/metrics)"]
        OTEL["OpenTelemetry Collector (OTLP gRPC :4317)"]
        GRAF["Grafana Dashboards"]
    end

    WEB --> NGX --> MW --> AUTH --> ROUTERS
    ROUTERS --> ENGINES
    ENGINES --> ADAPTERS
    ENGINES --> PG
    ENGINES --> OBJ
    ENGINES --> OPA
    MW --> REDIS
    ROUTERS --> REDIS
    BEAT --> REDIS --> WORKER
    WORKER --> ENGINES
    MW --> PROM --> GRAF
    MW --> OTEL
```

---

## 2. Core Components

### 2.1 Presentation Tier (`frontend/`)
- **Framework**: Next.js 15 App Router (`output: "standalone"`), React 19, TypeScript.
- **Data Fetching & Validation**: TanStack Query (`@tanstack/react-query`) paired with a central `apiRequest()` client (`frontend/src/lib/api-client.ts`) handling automatic JWT bearer injection and single-flight refresh token rotation on HTTP `401`. Forms validate client-side via Zod (`frontend/src/lib/schemas.ts`).
- **UI Architecture**: Dark-first SOC aesthetic (`AppShell.tsx`) covering 14 main navigation views plus drill-down pages for `/assets/[id]`, `/findings/[id]`, and `/incidents/[id]`.

### 2.2 API & Security Gateway (`backend/app/main.py`, `backend/app/core/middleware.py`)
- **Middleware Pipeline**:
  1. `SecurityHeadersMiddleware`: Generates `X-Request-ID`, enforces `MAX_REQUEST_BYTES` (`2 MiB`), injects `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, `Content-Security-Policy`, and optional HSTS (`ENABLE_HSTS=true`), and records Prometheus latency/request counters.
  2. `RateLimitMiddleware`: Applies Redis-backed (with thread-safe in-memory fallback) sliding-window limits (`RATE_LIMIT_REQUESTS_PER_MINUTE` globally, stricter `AUTH_RATE_LIMIT_PER_MINUTE` on `/api/v1/auth/*`), returning HTTP `429` with `Retry-After`.
  3. `CORSMiddleware`: Configured strictly via `CORS_ORIGINS`.
- **Health & Telemetry Endpoints**:
  - `GET /health`: Liveness check (`{"status": "ok"}`).
  - `GET /ready`: Readiness probe executing `SELECT 1` against PostgreSQL.
  - `GET /metrics`: Prometheus text format exposition (`cloudsentinel_http_requests_total`, `cloudsentinel_http_request_duration_seconds`, `cloudsentinel_scans_total`, `cloudsentinel_findings_detected_total`, `cloudsentinel_incidents_created_total`, `cloudsentinel_remediations_total`).

### 2.3 Multi-Cloud Adapter Boundary (`backend/app/adapters/cloud/`)
All cloud interactions implement `CloudProviderAdapter` (`base.py`):
- `validate_credential_policy()` — rejects root accounts, `:root` role ARNs, and raw user passwords.
- `validate_connection()` — verifies caller identity and probes required read-only permissions before scanning.
- `discover_resources()` — normalizes cloud resources into `DiscoveredAsset` and topology edges into `DiscoveredRelationship`.
- `collect_events()` — collects and normalizes CloudTrail, Azure Activity Logs, and GCP Cloud Audit Logs into `NormalizedCloudEvent`.
- `collect_provider_findings()` — imports AWS GuardDuty, Azure Defender for Cloud, and GCP Security Command Center findings.
- `preview_remediation()`, `execute_remediation()`, `rollback_remediation()` — implements preview diffs, provider-verified execution, and state rollback.

### 2.4 Security Engines (`backend/app/engines/`)
- **`discovery/service.py`**: Performs incremental asset sync via SHA-256 `config_hash` comparison, records JSON field-level diffs in `resource_snapshots`, marks disappeared assets `is_deleted=True`, and maintains `resource_relationships`.
- **`detection/`**: Combines 35 built-in Python rules (`catalog.py`), safe declarative JSON AST rules (`ast_eval.py` — zero `eval`/`exec`), and OPA Rego policies (`opa_client.py` + `policies/rego/*.rego`) with an embedded deterministic evaluator fallback.
- **`scoring/engine.py`**: Transparent weighted finding risk scores (`0–100`), diminishing-returns asset risk union, and organization posture index (`0–100`), persisting full `scoring_breakdown` JSON on every finding.
- **`threat/engine.py` & `threat_intel/engine.py`**: Ingests normalized events, evaluates IOC matches (IP, CIDR, domain, credential hash prefix, user-agent), and scores behavioural anomalies (login bursts, API frequency spikes, impossible travel/new country context, privilege escalation, defense evasion, data exfiltration).
- **`correlation/engine.py`**: Correlates multi-stage attack chains (e.g., unfamiliar login -> role assumption -> IAM policy creation -> sensitive bucket access -> abnormal bytes transferred) and deduplicates correlated alerts into `Incident` records with `IncidentTimeline` entries.
- **`ai/`**: Context sanitizer (`sanitizer.py`), citation & epistemic grounder (`grounding.py`), and `AIInvestigationEngine` (`engine.py`).
- **`compliance/engine.py`**: Evaluates technical control posture across CIS, NIST CSF, NIST SP 800-53, ISO/IEC 27001, SOC 2, PCI DSS, and GDPR.
- **`remediation/engine.py`**: Enforces read-only defaults, approval records, dual-control emergency checks, dry-run simulation, provider confirmation, and rollback.
- **`reporting/engine.py`**: Renders ReportLab PDFs and CSV exports from live database records into S3/MinIO or local object storage.

---

## 3. End-to-End Scan & Correlation Sequence

```mermaid
sequenceDiagram
    participant API as FastAPI / Celery Worker
    participant Cloud as Cloud Adapter (AWS/Azure/GCP)
    participant Disc as AssetDiscoveryEngine
    participant Threat as ThreatMonitoringEngine
    participant Detect as DetectionEngine + OPA
    participant Corr as EventCorrelationEngine
    participant Notify as NotificationDispatcher

    API->>Cloud: validate_connection()
    Cloud-->>API: ConnectionValidationResult
    API->>Cloud: discover_resources()
    Cloud-->>API: DiscoveredAsset[], DiscoveredRelationship[]
    API->>Disc: sync_assets() -> Snapshots & Diffs
    API->>Cloud: collect_events()
    API->>Threat: ingest_and_analyze_events() + ThreatIntel IOC match
    API->>Detect: evaluate_account() + calculate_finding_risk_score()
    API->>Corr: correlate_organization() -> Incident + IncidentTimeline
    API->>Notify: dispatch_event() (dedup + HMAC/Slack/Teams/SMTP)
```

---

## 4. Background Worker & Queue Topology (`backend/app/workers/`)

Celery routes workloads onto dedicated queues (`celery_app.py`):
- `scans`: `run_cloud_account_scan` (isolated per-account execution with `max_retries=3`, exponential backoff + jitter; failures route to `dlq` via `record_dead_letter` without blocking sibling accounts).
- `notifications`: `retry_pending_notifications` (periodic retry every 2 minutes via Beat).
- `reports`: Scheduled compliance/posture PDF & CSV exports (`dispatch_due_scheduled_jobs` every 5 minutes).
- `default`: `sync_threat_feed_task` and daily `enforce_retention_policies` pruning expired events, snapshots, and audit records per organization `OrganizationSettings`.
- `dlq`: Dead-letter queue for exhausted task retries.
