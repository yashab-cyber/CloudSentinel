# CloudSentinel

**AI-Based Cloud Security Misconfiguration & Threat Monitoring Platform (CSPM & Cloud Threat Detection)**

[![CI/CD](https://github.com/yashab-cyber/CloudSentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/yashab-cyber/CloudSentinel/actions/workflows/ci.yml)
[![CodeQL](https://github.com/yashab-cyber/CloudSentinel/actions/workflows/codeql.yml/badge.svg)](https://github.com/yashab-cyber/CloudSentinel/actions/workflows/codeql.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Next.js 15](https://img.shields.io/badge/Next.js-15-000000?logo=nextdotjs&logoColor=white)](https://nextjs.org/)

CloudSentinel is a production-grade, multi-tenant **Cloud Security Posture Management (CSPM)** and **Cloud Threat Detection** platform. It continuously inventories cloud infrastructure across **Amazon Web Services (AWS)**, **Microsoft Azure**, and **Google Cloud Platform (GCP)**, evaluates deterministic Python and **Open Policy Agent (OPA) Rego** rules, detects behavioural anomalies and threat intelligence IOCs, correlates multi-stage attack chains into deduplicated incidents, grounds AI-assisted investigations strictly in collected evidence, maps technical controls to 7 compliance frameworks, and enforces approval-gated remediation workflows.

---

## Core Design Principles

1. **Read-Only Cloud Defaults**: Cloud connections default strictly to `read_only` permissions (AWS `SecurityAudit` cross-account role with `ExternalId`, Azure `Security Reader`, GCP `roles/iam.securityReviewer` + `roles/viewer`). Root credentials and `:root` role ARNs are rejected at validation time.
2. **Zero Fabricated Metrics**: Every dashboard metric, asset risk score, compliance status, finding, and PDF/CSV report is computed from live database records and provider APIs.
3. **Evidence-Grounded AI**: AI investigations strictly separate `confirmed_observations` (tied to stored DB evidence IDs), `suspected_threats`, and `ai_hypotheses`. Credentials are scrubbed, cloud logs are fenced inside `<untrusted_cloud_data>` tags against prompt injection, and a deterministic fallback engine operates when no LLM key is configured.
4. **Safety-Gated Remediation**: Live mutations require both organization-level `allow_write_remediation=true` and account-level `access_mode="read_write"`, explicit approval (plus dual-control approval for emergency actions), before/after diffs, dry-run simulation, and provider verification before marking success.
5. **Hardened Platform Security**: `bcrypt` password hashing, rotating JWT sessions, RFC 6238 TOTP MFA, 5-role backend RBAC, `HKDF-SHA256` + `AES-256-GCM` credential encryption bound to `organization_id`, SSRF outbound filtering, sliding-window rate limits, CSP/HSTS headers, and SHA-256 hash-chained audit logs.

---

## System Architecture

```mermaid
flowchart LR
    UI["Next.js 15 TypeScript SOC UI<br/>(Tailwind + TanStack Query + Recharts + Zod)"] --> NGINX["Nginx Reverse Proxy<br/>(Rate Limit + Security Headers)"]
    NGINX --> API["FastAPI REST API<br/>(/api/v1 + OpenAPI)"]
    API --> PG["PostgreSQL 16+<br/>(38 Tables + GIN Full-Text Search)"]
    API --> REDIS["Redis 7+<br/>(Rate Limit, Token Revocation, Celery Broker)"]
    API --> OBJ["Object Storage<br/>(S3 / MinIO / Local Store)"]
    API --> OPA["OPA Rego Server<br/>(:8181 + Embedded Rego Fallback)"]
    API --> AI["AI Investigation Engine<br/>(OpenAI / Anthropic / Ollama / Deterministic)"]
    REDIS --> WORKER["Celery Workers & Beat<br/>(Scans, Notifications, Reports, DLQ, Retention)"]
    WORKER --> ADAPTERS["CloudProviderAdapter Registry<br/>(AWS boto3, Azure ARM/Graph, GCP REST)"]
    ADAPTERS --> CLOUDS["AWS / Azure / GCP Accounts"]
    API --> OBS["OpenTelemetry + Prometheus + Grafana"]
```

---

## Feature Matrix

| Subsystem | Implemented Capabilities |
| :--- | :--- |
| **Multi-Cloud Adapters** | `AWSCloudAdapter` (STS `AssumeRole`, IAM, S3, EC2, VPC, SG, EBS, KMS, RDS, EKS, Lambda, ELBv2, API Gateway v2, CloudTrail, GuardDuty); `AzureCloudAdapter` (Managed Identity / Entra Service Principal, ARM, Graph, Storage, VMs, NSGs, Key Vault, Defender for Cloud, Activity Logs); `GCPCloudAdapter` (Workload Identity / Service Account JWT, Storage, Compute, VPC Firewalls, IAM, Cloud Audit Logs, Security Command Center). |
| **Asset Discovery** | Continuous discovery across 18+ resource categories, SHA-256 `config_hash` change detection, `ResourceSnapshot` diffs, and `ResourceRelationship` topology edges. |
| **Misconfiguration Engine** | 35 built-in rules across Storage, IAM, Network, Compute, Database, and Logging (`backend/app/engines/detection/catalog.py`), 6 OPA/Rego policy bundles (`policies/rego/*.rego`), plus custom AST & Rego rules via `POST /api/v1/rules`. |
| **Threat Monitoring & Correlation** | Login bursts, API frequency spikes, impossible travel / geographic context (never classifying an IP malicious solely by geography), privilege escalation, defense evasion, and data exfiltration bursts correlated into deduplicated `Incident` timelines. |
| **Threat Intelligence** | `stix_json`, `json_list`, and `csv` external feeds + manual IOCs (`ip`, `cidr`, `domain`, `credential_hash_prefix`, `user_agent`) with source attribution, expiration, confidence scoring, and false-positive management. |
| **Risk & Posture Scoring** | Transparent `calculate_finding_risk_score()`, `calculate_asset_risk_score()`, and `calculate_posture_score()` with explicit `scoring_breakdown` JSON. |
| **AI Investigation** | `AIInvestigationEngine` with secret redaction (`sanitizer.py`), untrusted log fencing, evidence citation validation (`grounding.py`), configurable OpenAI/Anthropic/Ollama providers, and deterministic evidence fallback. |
| **Controlled Remediation** | `propose` -> `approve` (dual-control for emergency) -> `dry_run` / `execute` -> provider confirmation -> `rollback` for S3 Public Access Block, S3 encryption, EC2 IMDSv2, IAM access key deactivation, Azure Storage blob access, and GCS uniform access. |
| **Compliance Mapping** | Technical control assessments for **CIS Benchmarks**, **NIST CSF 2.0**, **NIST SP 800-53 Rev. 5**, **ISO/IEC 27001:2022**, **SOC 2**, **PCI DSS v4.0**, and **GDPR Art. 32** (explicitly distinguished from legal certification). |
| **Notifications & Reports** | Encrypted Email (SMTP), Slack, Microsoft Teams, and HMAC-SHA256 signed Webhooks with deduplication and retry backoff; PDF (ReportLab) & CSV reports stored in S3/MinIO or local object storage. |
| **Enterprise Auth & RBAC** | Email/password (`bcrypt`), email verification, password reset, TOTP MFA + recovery codes, OIDC authorize URL integration, session management, 5 system roles (`Organization Owner`, `Security Administrator`, `Security Analyst`, `Auditor`, `Viewer`), and strict `organization_id` isolation. |

---

## Repository Structure

```text
CloudSentinel/
├── .github/                  # CI/CD, CodeQL, release workflows, Dependabot, issue & PR templates
├── backend/
│   ├── alembic/              # Database migrations (PostgreSQL schema + GIN FTS triggers)
│   ├── app/
│   │   ├── adapters/         # Cloud providers (aws, azure, gcp) & notification dispatcher
│   │   ├── api/v1/           # Versioned FastAPI routers
│   │   ├── core/             # Config, AEAD crypto, SSRF guard, rate limit, metrics, middleware, storage
│   │   ├── db/               # SQLAlchemy async models (38 tables) & session management
│   │   ├── engines/          # discovery, detection, scoring, threat, threat_intel, correlation, ai, compliance, remediation, reporting
│   │   ├── schemas/          # Strict Pydantic v2 request/response schemas
│   │   ├── services/         # Auth, RBAC, audit chain, scan orchestrator, unified FTS search
│   │   └── workers/          # Celery app, beat schedule, async scan/sync/retry/retention/DLQ tasks
│   └── tests/                # Unit, integration, security, and end-to-end test suites
├── frontend/                 # Next.js 15 + TypeScript + Tailwind + Recharts + TanStack Query + Zod
├── policies/rego/            # OPA Rego security policies (storage, iam, network, compute, database, logging)
├── infra/
│   ├── helm/cloudsentinel/   # Kubernetes Helm chart
│   ├── k8s/                  # Base Namespace/ConfigMap/Secret + Workloads/Ingress manifests
│   ├── monitoring/           # Prometheus scrape/alerts, Grafana dashboards, OpenTelemetry Collector
│   ├── nginx/                # Hardened Nginx reverse proxy config
│   └── terraform/            # Read-only cloud onboarding IaC modules (AWS, Azure, GCP)
├── scripts/                  # PostgreSQL backup, verify, restore, and local test helpers
├── docs/                     # Complete technical, security, API, and operational documentation
├── docker-compose.yml        # Full local production-like stack
└── Makefile                  # Common dev, migration, test, and backup targets
```

---

## Quick Start

### Option 1: Docker Compose (Recommended)

```bash
# 1. Copy environment template and configure unique secrets
cp .env.example .env
# IMPORTANT: Generate unique random values for JWT_SECRET_KEY and CREDENTIAL_ENCRYPTION_KEY

# 2. Launch PostgreSQL, Redis, MinIO, OPA, Backend, Worker, Beat, Frontend, Nginx, OTel, Prometheus & Grafana
docker compose up --build -d

# 3. Verify API health & database readiness
curl -s http://localhost:8000/health
curl -s http://localhost:8000/ready
```

Endpoints exposed locally:
- **CloudSentinel Web UI (via Nginx)**: `http://localhost` (or direct Next.js on `http://localhost:3000`)
- **Backend REST API & OpenAPI Docs**: `http://localhost:8000/api/v1/docs`
- **OPA Server**: `http://localhost:8181`
- **Prometheus**: `http://localhost:9090`
- **Grafana**: `http://localhost:3001` (default admin password in `docker-compose.yml` — change immediately)

### Option 2: Local Development From Source

1. **Backend & Workers**:
   ```bash
   cd backend
   python3 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   export DATABASE_URL="postgresql+asyncpg://cloudsentinel:cloudsentinel_dev@localhost:5432/cloudsentinel"
   export DATABASE_SYNC_URL="postgresql+psycopg2://cloudsentinel:cloudsentinel_dev@localhost:5432/cloudsentinel"
   alembic upgrade head
   uvicorn app.main:app --reload --port 8000
   ```
2. **Frontend Dashboard**:
   ```bash
   cd frontend
   npm install
   NEXT_PUBLIC_API_URL="http://localhost:8000/api/v1" npm run dev
   ```

---

## Testing & Verification

```bash
# Backend unit, integration, security, and E2E tests
cd backend && PYTHONPATH=. pytest -v --cov=app

# Frontend TypeScript check & Next.js production build
cd frontend && npm run typecheck && npm run build
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for running tests against a dedicated local PostgreSQL instance with `scripts/run_local_postgres_tests.sh`.

---

## Documentation Index

| Guide | Description |
| :--- | :--- |
| [Architecture](docs/ARCHITECTURE.md) | Component breakdown, data flows, multi-tenant isolation, worker topology |
| [Installation Guide](docs/INSTALLATION.md) | Prerequisites, Docker Compose, local source setup, initial onboarding |
| [Development Guide](docs/DEVELOPMENT.md) | Local dev workflow, Alembic migrations, custom adapters & tests |
| [Production Deployment](docs/PRODUCTION_DEPLOYMENT.md) | Secrets hardening, TLS/Nginx, Kubernetes, Helm, Terraform, scaling, monitoring |
| [API Reference](docs/API.md) | Complete REST API v1 endpoints, permissions, rate limits, examples |
| [Database Schema](docs/DATABASE_SCHEMA.md) | ER diagram, 38 normalized tables, GIN FTS triggers, retention |
| [Cloud Integrations](docs/CLOUD_INTEGRATIONS.md) | AWS, Azure, and GCP setup, rotation, health checks |
| [IAM Permissions](docs/IAM_PERMISSIONS.md) | Least-privilege read-only policies and optional remediation permissions |
| [Detection Rules](docs/DETECTION_RULES.md) | Full catalog of 35 built-in rules, Rego bundles, custom AST rules |
| [AI Configuration](docs/AI_CONFIGURATION.md) | LLM providers, evidence grounding, prompt-injection & secret protection |
| [Security Model](docs/SECURITY_MODEL.md) | Crypto envelope, 5-role RBAC matrix, SSRF defenses, audit hash chain |
| [Backup & Recovery](docs/BACKUP_AND_RECOVERY.md) | PostgreSQL backup/verify/restore runbooks, master key recovery |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Diagnostics for auth, cloud validation, remediation blocks, OPA/AI |
| [Contributing](docs/CONTRIBUTING.md) | Branching, security checklist, and PR verification requirements |
| [Security Policy](SECURITY.md) | Coordinated vulnerability disclosure process |
