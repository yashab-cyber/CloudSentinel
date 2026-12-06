# CloudSentinel

**AI-Based Cloud Security Misconfiguration & Threat Monitoring Platform (CSPM & Cloud Threat Detection)**

[![CI/CD](https://github.com/yashab-cyber/CloudSentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/yashab-cyber/CloudSentinel/actions/workflows/ci.yml)
[![CodeQL](https://github.com/yashab-cyber/CloudSentinel/actions/workflows/codeql.yml/badge.svg)](https://github.com/yashab-cyber/CloudSentinel/actions/workflows/codeql.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Next.js 16](https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs&logoColor=white)](https://nextjs.org/)
[![SQLite WAL](https://img.shields.io/badge/Database-SQLite%20WAL-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)

CloudSentinel is a production-grade, multi-tenant **Cloud Security Posture Management (CSPM)** and **Cloud Threat Detection** platform engineered cleanly around **SQLite (WAL mode)** and FastAPI's built-in **`asyncio` background workers & scheduler** — requiring zero external PostgreSQL, Redis, or Celery daemons while keeping enterprise-grade security controls intact.

It supports connecting **AWS**, **Azure**, **GCP**, and a built-in stateful **Demo Sandbox Cloud Target** for live presentations and academic evaluation: discovering assets & topology relationships, evaluating deterministic Python and **OPA/Rego** rules, detecting behavioural anomalies and Threat Intelligence IOCs, correlating attack chains into incidents, generating evidence-grounded AI investigations, assessing 7 compliance frameworks, and executing approval-gated remediations with rollback.

---

## Architecture & Why SQLite + Built-in Asyncio Replaces Postgres / Redis / Celery

- **Database (`SQLite` with WAL + Foreign Keys)**: Instead of requiring an external PostgreSQL server, CloudSentinel runs natively on SQLite with `PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=30000`, `PRAGMA synchronous=NORMAL`, Alembic schema migrations, and online `sqlite3.backup()` hot backups (`scripts/sqlite_ops.py`).
- **Background Jobs & Rate Limiting (No Redis or Celery Needed)**: Previously Redis/Celery were included for multi-node distributed task queues, Beat cron jobs, and distributed rate limiting. In this streamlined architecture, JWT session revocation already queries SQLite directly (`UserSession`), sliding-window rate limiting runs cleanly in-process via `asyncio.Lock`, and async scans, retries, notification retries, scheduled jobs, and data retention execute via FastAPI `BackgroundTasks` and an in-process `asyncio` scheduler managed in [app/workers/tasks.py](backend/app/workers/tasks.py) and [app/main.py](backend/app/main.py).

```mermaid
flowchart LR
    UI["Next.js 16 TypeScript SOC UI<br/>(Tailwind + TanStack Query + Recharts + Zod)"] --> API["FastAPI REST API<br/>(/api/v1 + OpenAPI + Rate Limiter)"]
    API --> SQLITE["SQLite WAL Database<br/>(38 Tables + Alembic Migrations)"]
    API --> OBJ["Local Object Storage<br/>(./data/objects PDF/CSV Reports)"]
    API --> BG["In-Process Asyncio Tasks & Scheduler<br/>(Scans, Retries, Reports, Retention)"]
    API --> OPA["OPA Rego Server<br/>(:8181 Optional + Embedded Rego Fallback)"]
    API --> AI["AI Investigation Engine<br/>(OpenAI / Anthropic / Ollama / Deterministic)"]
    BG --> ADAPTERS["CloudProviderAdapter Registry<br/>(AWS, Azure, GCP, Demo Sandbox Target)"]
    ADAPTERS --> TARGETS["Cloud Accounts & Demo Sandbox Target"]
```

---

## Core Design Principles

1. **Read-Only Cloud Defaults**: Cloud connections default strictly to `read_only` permissions (`AWS` cross-account `ExternalId`, `Azure` Service Principal / Managed Identity, `GCP` Workload Identity / Service Account, and `Demo Sandbox`). Root credentials and `:root` ARNs are rejected at validation time.
2. **Transparent Demo Target vs. Real Clouds**: Real AWS/Azure/GCP adapters make authentic SDK/API calls and fail honestly if credentials are missing. The built-in **`demo` Sandbox Adapter** ([demo.py](backend/app/adapters/cloud/demo.py)) is explicitly labeled **`DEMO`** so college project demos work live without real cloud billing accounts.
3. **Evidence-Grounded AI**: AI investigations separate `confirmed_observations` (linked to stored finding/event IDs), `suspected_threats`, and `ai_hypotheses`, redact credentials, fence untrusted logs in `<untrusted_cloud_data>`, and use a deterministic grounded fallback when no external LLM key is configured.
4. **Safety-Gated Remediation**: Live changes require organization `allow_write_remediation=true`, account `access_mode="read_write"`, explicit approval, dry-run diff preview, provider verification, and rollback support.
5. **Hardened Security**: `bcrypt` password hashing, rotating JWT sessions, RFC 6238 TOTP MFA, 5-role RBAC, `HKDF-SHA256` + `AES-256-GCM` credential encryption bound to `organization_id`, SSRF outbound filtering, rate limiting, security headers, and SHA-256 hash-chained audit logs.

---

## Demo Cloud Target (College Project Presentation Ready)

CloudSentinel ships with a stateful **Demo Cloud Target** (`DemoCloudAdapter`, `provider="demo"`) plus an automated seeder (`scripts/demo_target.py`):
- **8 Realistic Cloud Assets**: Exposed customer S3 bucket, wildcard IAM role, IAM user with stale key & disabled MFA, open SSH/PostgreSQL security group, public VM running IMDSv1, unencrypted public database, disabled CloudTrail logging, public Kubernetes endpoint, plus a compliant KMS key.
- **Simulated Attack Chain Telemetry**: Console sign-in from known bad IOC IP `198.51.100.77` -> `AssumeRole` -> `PutUserPolicy` -> `StopLogging` -> `850 MB GetObject` exfiltration, automatically correlated into an active Critical **Incident** with Timeline & Threat Intel IOC hits.
- **Stateful Remediation & Rollback**: Executing remediation actions (e.g., `s3_block_public_access`, `s3_enable_encryption`, `ec2_enforce_imdsv2`, `sg_restrict_ingress`, `iam_revoke_access_key`) mutates the sandbox target state so re-scanning automatically marks fixed findings **`resolved`** and increases the **Posture Score**, and rolling back restores pre-change state cleanly.

Launch the demo either from CLI or directly from the Web UI:
- **One-Command Demo Launch**:
  ```bash
  make demo
  # or: python3 start.py --yes --demo
  ```
  Log in at `http://localhost:3000/login` with **`demo@cloudsentinel.io`** / **`DemoCloudSentinel!2026`**.
- **Web UI Button**: Sign in -> go to **Cloud Accounts** (`/cloud-accounts`) -> click **Launch Demo Target** (or connect a custom `demo` account).

---

## Repository Structure

```text
CloudSentinel/
├── .github/                  # CI/CD (SQLite tests + Next.js build + Rego + Trivy) & CodeQL
├── backend/
│   ├── alembic/              # SQLite database migrations
│   ├── app/
│   │   ├── adapters/         # Cloud providers (aws, azure, gcp, demo) & notification dispatcher
│   │   ├── api/v1/           # Versioned FastAPI routers
│   │   ├── core/             # Config, AEAD crypto, SSRF guard, asyncio rate limiter, metrics, storage
│   │   ├── db/               # SQLAlchemy async models (38 tables) & SQLite WAL session engine
│   │   ├── engines/          # discovery, detection, scoring, threat, threat_intel, correlation, ai, compliance, remediation, reporting
│   │   ├── schemas/          # Strict Pydantic v2 request/response schemas
│   │   ├── services/         # Auth, RBAC, audit chain, scan orchestrator, SQLite search
│   │   └── workers/          # Built-in asyncio background tasks, retries & periodic scheduler
│   └── tests/                # Unit, integration, security, demo target, and E2E tests
├── frontend/                 # Next.js 16 + TypeScript + Tailwind + Recharts + TanStack Query + Zod
├── policies/rego/            # OPA Rego security policies (storage, iam, network, compute, database, logging)
├── infra/                    # Helm, K8s, Nginx, Prometheus/Grafana/OTel, Terraform cloud onboarding
├── scripts/
│   ├── demo_target.py        # Demo Cloud Target seeder & reset helper
│   └── sqlite_ops.py         # Online SQLite hot backup, integrity verify, and restore
├── docs/                     # Architecture, API, Security, AI, Detection Rules & Troubleshooting docs
├── start.py                  # Interactive SQLite bootstrapper, dependency installer & stack launcher
├── docker-compose.yml        # Local SQLite + Nginx + OPA + Prometheus + Grafana stack
└── Makefile                  # Common start, demo, migrate, test, build, and backup targets
```

---

## Quick Start

### Option 1: One-Command SQLite Quick Start (`start.py`) — Recommended

[`start.py`](start.py) uses only the Python standard library. It verifies system tools (`Python 3.12+`, `Node.js 18+`, `npm`), creates a virtualenv / installs missing Python (`backend/requirements.txt`) and frontend (`frontend/node_modules`) packages if absent, interactively prompts for `.env` and startup options, migrates SQLite with Alembic, prepares the Next.js build, and supervises the full stack cleanly.

```bash
# Interactive setup: check/install deps, prompt for .env & options, migrate SQLite, and start API + UI
python3 start.py

# Launch complete Demo Cloud Target + full stack (demo@cloudsentinel.io / DemoCloudSentinel!2026)
python3 start.py --yes --demo
# or via Makefile:
make demo

# Non-interactive SQLite start (accepts defaults, auto-generates strong JWT & encryption keys)
python3 start.py --yes

# Verify system tools, Python/npm dependencies, and .env configuration without starting servers
python3 start.py --check-only

# Force interactive .env & AI/SMTP/runtime reconfiguration
python3 start.py --reconfigure

# Run Next.js in hot-reload dev mode or force a fresh standalone production build
python3 start.py --mode dev
python3 start.py --mode prod --rebuild

# Custom bind host and ports (automatically updates NEXT_PUBLIC_API_URL and CORS_ORIGINS defaults)
python3 start.py --host 127.0.0.1 --backend-port 8000 --frontend-port 3000

# Skip automatic dependency installation or skip Alembic migrations
python3 start.py --skip-install --skip-migrations

# Show all CLI options
python3 start.py --help
```

| CLI Flag | Description |
| :--- | :--- |
| `--yes`, `--non-interactive` | Skip interactive prompts and accept defaults/existing `.env`. |
| `--reconfigure` | Force interactive `.env`, AI provider, SMTP, and port setup even if `.env` exists. |
| `--demo` | Seed realistic Demo Cloud Target (`demo@cloudsentinel.io`) before starting services. |
| `--mode {prod,dev}` | Frontend mode: `prod` (Next.js standalone server) or `dev` (`next dev`). |
| `--rebuild` | Force `npm run build` before launching in `prod` mode. |
| `--skip-install` | Verify packages without auto-installing missing OS/Python/npm dependencies. |
| `--skip-migrations` | Skip `alembic upgrade head` before startup. |
| `--host HOST` | Override service bind host (default `0.0.0.0`). |
| `--backend-port PORT` | Override FastAPI backend port (default `8000`). |
| `--frontend-port PORT` | Override Next.js frontend port (default `3000`). |
| `--check-only` | Run system, dependency, and `.env` checks and exit without starting servers. |

### Option 2: Docker Compose (SQLite Volume + Nginx + OPA + Monitoring)

```bash
# Launch OPA, SQLite Backend API, Next.js Frontend, Nginx, Prometheus & Grafana
docker compose up --build -d

# Verify API health & SQLite database readiness
curl -s http://localhost:8000/health
curl -s http://localhost:8000/ready

# Stop stack cleanly
docker compose down
```

Endpoints exposed locally:
- **CloudSentinel Web UI (Nginx in Docker Compose / Direct Next.js)**: `http://localhost` or `http://localhost:3000`
- **Backend REST API & OpenAPI Docs**: `http://localhost:8000/api/v1/docs`
- **Readiness & Prometheus Metrics**: `http://localhost:8000/ready` (`dialect=sqlite`) and `http://localhost:8000/metrics`
- **OPA Server** (optional in Docker Compose; embedded fallback built-in locally): `http://localhost:8181`
- **Prometheus & Grafana**: `http://localhost:9090` and `http://localhost:3001`

### Option 3: Manual Development From Source

1. **Backend API & SQLite**:
   ```bash
   cd backend
   python3 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   alembic upgrade head
   uvicorn app.main:app --reload --port 8000
   ```

2. **Frontend Dashboard**:
   ```bash
   cd frontend
   npm ci

   # Development mode
   NEXT_PUBLIC_API_URL="http://localhost:8000/api/v1" npm run dev

   # Standalone production build & run
   NEXT_PUBLIC_API_URL="http://localhost:8000/api/v1" npm run build
   cp -r .next/static .next/standalone/.next/static
   NODE_ENV=production PORT=3000 node .next/standalone/server.js
   ```

---

## Makefile Targets & SQLite Operational Scripts

```bash
make help            # Show all Makefile targets
make start           # Interactive check/install/.env wizard and full SQLite launch
make demo            # Seed Demo Cloud Target and start full stack (SQLite)
make demo-seed       # Seed/reset Demo Cloud Target data into SQLite database
make check           # Verify system tools, packages, and .env (--check-only)
make dev-up          # docker compose up --build -d
make dev-down        # docker compose down
make migrate         # Run Alembic SQLite migrations in backend/
make backend-test    # Run full backend pytest suite
make frontend-build  # Run Next.js typecheck, lint, and production build
make backup          # Create compressed online SQLite hot backup in backups/
```

Online SQLite backup, integrity check, and restore utility ([`scripts/sqlite_ops.py`](scripts/sqlite_ops.py)):
```bash
python3 scripts/sqlite_ops.py backup
python3 scripts/sqlite_ops.py verify backups/cloudsentinel_<timestamp>.db.gz
python3 scripts/sqlite_ops.py restore backups/cloudsentinel_<timestamp>.db.gz
```

Demo Target standalone CLI seeder ([`scripts/demo_target.py`](scripts/demo_target.py)):
```bash
cd backend && PYTHONPATH=. python3 ../scripts/demo_target.py --reset
```

---

## Testing & Verification

```bash
# Full backend unit, integration, security, demo target, and E2E test suite (SQLite)
cd backend && PYTHONPATH=. pytest -v --cov=app

# Focused SQLite, async background job & Demo Target tests
cd backend && PYTHONPATH=. pytest tests/integration/test_sqlite_and_background_jobs.py tests/integration/test_demo_target.py -v

# Verify Alembic migrations against SQLite
cd backend && SQLITE_DATABASE_PATH=./data/test_mig.db alembic upgrade head

# Frontend TypeScript check, Next.js typegen lint, and production build
cd frontend && npm run typecheck && npm run lint && npm run build

# Validate OPA Rego security policies (optional when OPA CLI is installed)
opa check ./policies/rego
```

---

## Documentation Index

| Guide | Description |
| :--- | :--- |
| [Architecture](docs/ARCHITECTURE.md) | Component breakdown, data flows, multi-tenant isolation |
| [Installation Guide](docs/INSTALLATION.md) | Prerequisites, Docker Compose, local source setup, initial onboarding |
| [Development Guide](docs/DEVELOPMENT.md) | Local dev workflow, Alembic migrations, custom adapters & tests |
| [Production Deployment](docs/PRODUCTION_DEPLOYMENT.md) | Secrets hardening, TLS/Nginx, Kubernetes, Helm, Terraform, scaling, monitoring |
| [API Reference](docs/API.md) | Complete REST API v1 endpoints, permissions, rate limits, examples |
| [Database Schema](docs/DATABASE_SCHEMA.md) | ER diagram, 38 normalized tables, search & retention |
| [Cloud Integrations](docs/CLOUD_INTEGRATIONS.md) | AWS, Azure, GCP, and Demo setup, rotation, health checks |
| [IAM Permissions](docs/IAM_PERMISSIONS.md) | Least-privilege read-only policies and optional remediation permissions |
| [Detection Rules](docs/DETECTION_RULES.md) | Full catalog of built-in rules, Rego bundles, custom AST rules |
| [AI Configuration](docs/AI_CONFIGURATION.md) | LLM providers, evidence grounding, prompt-injection & secret protection |
| [Security Model](docs/SECURITY_MODEL.md) | Crypto envelope, 5-role RBAC matrix, SSRF defenses, audit hash chain |
| [Backup & Recovery](docs/BACKUP_AND_RECOVERY.md) | Database backup/verify/restore runbooks, master key recovery |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Diagnostics for auth, cloud validation, remediation blocks, OPA/AI |
| [Contributing](docs/CONTRIBUTING.md) | Branching, security checklist, and PR verification requirements |
| [Security Policy](SECURITY.md) | Coordinated vulnerability disclosure process |
