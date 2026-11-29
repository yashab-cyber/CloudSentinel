# Production Deployment Guide

This guide covers hardening, container orchestration (Kubernetes & Helm), cloud account IaC onboarding, scaling, observability, and upgrade procedures for production CloudSentinel deployments.

---

## 1. Pre-Production Security Hardening Checklist

1. **Application Environment & Secrets (`Settings.validate_production_safety()`)**:
   - Set `APP_ENV=production`. Startup intentionally aborts if `JWT_SECRET_KEY` or `CREDENTIAL_ENCRYPTION_KEY` contain placeholder strings (`dev-only` or `replace`).
   - Generate unique 256-bit+ keys stored in AWS Secrets Manager, Azure Key Vault, GCP Secret Manager, or Kubernetes ExternalSecrets / SealedSecrets.
   - Set `DEBUG=false` and `ALLOW_PRIVATE_WEBHOOK_URLS=false`.
2. **TLS & Reverse Proxy**:
   - Terminate TLS 1.3 at your cloud Load Balancer / Ingress controller or an upstream TLS-enabled Nginx proxy.
   - Set `ENABLE_HSTS=true` so `SecurityHeadersMiddleware` emits `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.
   - Restrict `CORS_ORIGINS` strictly to your CloudSentinel UI origin(s), e.g., `https://cloudsentinel.example.com`.
3. **Database & Object Storage**:
   - Provision PostgreSQL 16+ with Multi-AZ HA, TLS-enforced connections, automated daily snapshots, and `scripts/backup_postgres.sh`.
   - Provision Redis 7+ with persistence (`appendonly yes`) and TLS/AUTH in private subnets.
   - Set `OBJECT_STORAGE_BACKEND=s3` targeting an encrypted S3/MinIO bucket with versioning and access logging enabled.
4. **Read-Only Cloud Guardrails**:
   - Keep `OrganizationSettings.allow_write_remediation=false` and `CloudAccount.access_mode="read_only"` unless an organization explicitly approves controlled write remediation.

---

## 2. Kubernetes Deployment

Manifests are located under `infra/k8s/`:
- `infra/k8s/base.yaml`: Namespace (`cloudsentinel`), `ConfigMap`, and secret template (`cloudsentinel-secrets-template`).
- `infra/k8s/workloads.yaml`: Deployments (`cloudsentinel-backend`, `cloudsentinel-worker`, `cloudsentinel-frontend`, `opa`), Services, liveness/readiness probes (`/health`, `/ready`), non-root `securityContext`, resource limits, and Ingress.

```bash
# 1. Create the namespace and inspect/replace placeholder secrets before applying
kubectl apply -f infra/k8s/base.yaml

# 2. Replace cloudsentinel-secrets-template with sealed/external production secrets
# 3. Deploy backend, worker, frontend, OPA, and Ingress
kubectl apply -f infra/k8s/workloads.yaml
```

---

## 3. Helm Deployment

The Helm chart resides in `infra/helm/cloudsentinel/`:
```bash
helm upgrade --install cloudsentinel ./infra/helm/cloudsentinel \
  --namespace cloudsentinel \
  --create-namespace \
  --set image.backend=ghcr.io/<org>/cloudsentinel/backend:1.0.0 \
  --set image.frontend=ghcr.io/<org>/cloudsentinel/frontend:1.0.0 \
  --set ingress.host=cloudsentinel.example.com
```
Ensure a Kubernetes `Secret` named `cloudsentinel-secrets` and `ConfigMap` named `cloudsentinel-config` exist in the target namespace before rollout.

---

## 4. Terraform Cloud Account Onboarding

Least-privilege read-only onboarding modules are included in `infra/terraform/`:
- **AWS**: `infra/terraform/aws-readonly-role/main.tf` — provisions `CloudSentinelReadOnlyScannerRole` with `sts:ExternalId` condition and `arn:aws:iam::aws:policy/SecurityAudit`.
- **Azure**: `infra/terraform/azure-service-principal/main.tf` — provisions an Entra ID Application & Service Principal assigned `Security Reader` at subscription scope.
- **GCP**: `infra/terraform/gcp-workload-identity/main.tf` — provisions `cloudsentinel-readonly` service account with `roles/iam.securityReviewer` and `roles/viewer`.

---

## 5. Horizontal Scaling & Worker Queues

- **API Tier (`cloudsentinel-backend`)**: Stateless FastAPI behind Gunicorn (`UvicornWorker`). Scale replicas horizontally; session revocation and rate limits coordinate via Redis (`REDIS_URL`).
- **Worker Tier (`cloudsentinel-worker`)**: Scale scan workers independently by separating queues:
  ```bash
  celery -A app.workers.celery_app worker -Q scans --concurrency=8
  celery -A app.workers.celery_app worker -Q notifications,reports,default --concurrency=4
  ```
- **Beat Scheduler**: Run exactly **1** `celery beat` replica to avoid duplicate periodic job enqueues.

---

## 6. Observability & Alerting

- **Prometheus**: Configured in `infra/monitoring/prometheus/prometheus.yml` scraping `/metrics` every 15s, with alert rules in `alerts.yml` (`CloudSentinelAPIDown`, `HighHTTP5xxRate`). Note that `infra/nginx/nginx.conf` restricts `/metrics` to private RFC1918/loopback subnets.
- **OpenTelemetry**: Enable with `OTEL_ENABLED=true` and `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4317` (`infra/monitoring/otel-collector-config.yml`).
- **Grafana**: Provisioned automatically via `infra/monitoring/grafana/provisioning/` with dashboard `cloudsentinel-overview.json`.

---

## 7. Zero-Downtime Upgrades & Rollbacks

1. Take a verified PostgreSQL backup (`bash scripts/backup_postgres.sh && bash scripts/verify_backup.sh <dump>`).
2. Run backward-compatible Alembic migrations (`alembic upgrade head`) before shifting traffic to the new container tag.
3. Roll out updated `backend`, `worker`, `beat`, and `frontend` images.
4. To roll back: revert container image tags, run `alembic downgrade -1` if schema changes need reversal, or restore from the verified dump (`scripts/restore_postgres.sh`).
