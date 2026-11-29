# Changelog

All notable changes to CloudSentinel will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-30

### Added
- **Multi-Cloud Integration Engine**: Provider-independent `CloudProviderAdapter` with full adapters for AWS (`boto3` STS `AssumeRole`, IAM, S3, EC2, VPC, Security Groups, CloudTrail, KMS, RDS, EKS, Lambda, ELBv2, API Gateway, GuardDuty), Microsoft Azure (Managed Identity, Entra Service Principal, ARM, Graph, Storage, VMs, NSGs, Key Vault, Defender for Cloud, Activity Logs), and GCP (Workload Identity, Service Account JWT, Storage, Compute, VPC Firewalls, IAM, Cloud Audit Logs, Security Command Center).
- **Continuous Asset Discovery**: Incremental SHA-256 `config_hash` snapshots, JSON configuration diffs, and `ResourceRelationship` topology graph mapping.
- **Misconfiguration & Policy Engine**: 35 built-in rules across Storage, IAM, Network, Compute, Database, and Logging/Monitoring, OPA/Rego policy bundles (`policies/rego/*.rego`), and safe custom AST/Rego rule APIs.
- **Behavioural Threat Monitoring & Incident Correlation**: Anomaly scoring across logins, API spikes, privilege escalations, defense evasion, and data exfiltration; multi-stage attack chain correlation into deduplicated `Incident` timelines.
- **Threat Intelligence Engine**: STIX 2.1 JSON, JSON, and CSV feed ingestion, manual IOC tracking, CIDR/IP/domain/credential-prefix matching, expiration, and false-positive management.
- **Deterministic Risk & Posture Scoring**: Weighted finding risk model, probabilistic asset risk union, and organization posture score with transparent `scoring_breakdown`.
- **Evidence-Grounded AI Investigation**: Strict separation of `confirmed_observations`, `suspected_threats`, and `ai_hypotheses`, secret redaction, `<untrusted_cloud_data>` prompt-injection fencing, configurable OpenAI/Anthropic/Ollama providers, and deterministic evidence fallback.
- **Controlled Remediation Framework**: Read-only defaults, approval workflow, dual-control emergency checks, dry-run mode, provider-confirmed execution, and state rollback.
- **Compliance Mapping**: Technical posture mapping across CIS Benchmarks, NIST CSF, NIST SP 800-53, ISO/IEC 27001, SOC 2, PCI DSS, and GDPR.
- **Enterprise Auth, Multi-Tenancy, Reporting & Operations**: `bcrypt` + rotating JWT + RFC 6238 TOTP MFA + recovery codes, 5-role RBAC, AES-256-GCM envelope encryption, SSRF protection, hash-chained audit logs, PDF/CSV report generation, Email/Slack/Teams/Webhook notifications, and PostgreSQL GIN full-text search.
- **Next.js 15 SOC Dashboard**: Dark-first 14-module cybersecurity UI with Recharts analytics, TanStack Query state management, and Zod validation.
- **Deployment & Observability Infrastructure**: Docker Compose, Kubernetes manifests, Helm chart, Terraform onboarding modules, Nginx reverse proxy, Prometheus, Grafana, OpenTelemetry Collector, and PostgreSQL backup/verify/restore scripts.
