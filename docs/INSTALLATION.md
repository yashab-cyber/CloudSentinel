# Installation Guide

This guide covers deploying CloudSentinel using **Docker Compose** (recommended for evaluation and single-host deployments) or running all services directly from source.

---

## 1. Prerequisites

### Containerized Deployment
- **Docker Engine** 24+ and **Docker Compose** v2 (`docker compose`)
- Minimum 4 vCPU, 8 GB RAM recommended for PostgreSQL, Redis, MinIO, OPA, Backend, Celery workers, Next.js, Prometheus, and Grafana.

### Local Source Installation
- **Python** 3.12+
- **Node.js** 22+ and **npm** 10+
- **PostgreSQL** 16+ (primary recommended database; if PostgreSQL is unavailable locally, CloudSentinel automatically falls back to **SQLite** at `./data/cloudsentinel.db` when `DB_FALLBACK_TO_SQLITE=true`)
- **Redis** 7+ (optional for local development/tests; falls back to in-memory rate limiting; required for multi-worker Celery production queues)
- **Open Policy Agent (OPA)** binary or container (optional; falls back cleanly to embedded Rego evaluation when unreachable)

---

## 2. Containerized Installation (Docker Compose)

1. **Create your `.env` configuration**:
   ```bash
   cp .env.example .env
   ```
   Generate cryptographically secure secrets for `.env`:
   ```bash
   python3 -c 'import secrets; print("JWT_SECRET_KEY=" + secrets.token_hex(32)); print("CREDENTIAL_ENCRYPTION_KEY=" + secrets.token_hex(32))'
   ```
   Update `POSTGRES_PASSWORD`, `OBJECT_STORAGE_SECRET_KEY`, and `GRAFANA_PASSWORD` in `.env` (or pass environment variables directly to `docker compose`).

2. **Start the full stack**:
   ```bash
   docker compose up --build -d
   ```
   This builds and starts: `postgres`, `redis`, `minio`, `opa`, `backend` (auto-runs `alembic upgrade head`), `worker`, `beat`, `frontend`, `nginx`, `otel-collector`, `prometheus`, and `grafana`.

3. **Verify service health**:
   ```bash
   curl -fsS http://localhost:8000/health
   curl -fsS http://localhost:8000/ready
   ```

4. **Access the platform**:
   - Web Console (Nginx reverse proxy): `http://localhost`
   - Direct Next.js UI: `http://localhost:3000`
   - FastAPI Interactive OpenAPI Docs: `http://localhost:8000/api/v1/docs`
   - Grafana Monitoring: `http://localhost:3001`
   - Prometheus Metrics: `http://localhost:9090`

---

## 3. Local Source Installation

### 3.1 PostgreSQL & Redis Setup
Ensure a PostgreSQL 16+ database and user exist:
```sql
CREATE USER cloudsentinel WITH PASSWORD 'cloudsentinel_dev';
CREATE DATABASE cloudsentinel OWNER cloudsentinel;
```

### 3.2 Backend API & Migrations
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

export APP_ENV=development
export DATABASE_URL="postgresql+asyncpg://cloudsentinel:cloudsentinel_dev@localhost:5432/cloudsentinel"
export DATABASE_SYNC_URL="postgresql+psycopg2://cloudsentinel:cloudsentinel_dev@localhost:5432/cloudsentinel"
export REDIS_URL="redis://localhost:6379/0"
export CELERY_BROKER_URL="redis://localhost:6379/1"
export CELERY_RESULT_BACKEND="redis://localhost:6379/2"

# Apply PostgreSQL schema and full-text search triggers
alembic upgrade head

# Start FastAPI server
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### 3.3 Celery Worker & Beat (Optional for Background Jobs)
In separate terminals inside `backend/` with `.venv` activated:
```bash
celery -A app.workers.celery_app worker -Q default,scans,notifications,reports --loglevel=info
celery -A app.workers.celery_app beat --loglevel=info
```

### 3.4 Frontend Dashboard
```bash
cd frontend
npm install
NEXT_PUBLIC_API_URL="http://localhost:8000/api/v1" npm run dev
```
Open `http://localhost:3000/register` to register your first organization and `Organization Owner` account.

---

## 4. Initial Onboarding Walkthrough

1. Navigate to `/register`, create your organization and owner account (password minimum 10 characters).
2. In development/test environments, `/api/v1/auth/register` returns a `verification_token_preview` so you can verify your email via `/verify-email` without configuring an external SMTP server.
3. Log in at `/login` and visit **Settings** (`/settings`) to configure TOTP MFA, organization retention windows, and optional external AI providers.
4. Visit **Cloud Accounts** (`/cloud-accounts`) to connect an AWS cross-account IAM Role, Azure Service Principal / Managed Identity, or GCP Workload Identity / Service Account.
5. Click **Validate Permissions** and then **Run Scan** to perform asset discovery, misconfiguration evaluation, event ingestion, and posture calculation.
