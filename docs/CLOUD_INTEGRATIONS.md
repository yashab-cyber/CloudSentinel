# Cloud Integrations Guide

CloudSentinel implements a provider-independent `CloudProviderAdapter` interface (`backend/app/adapters/cloud/base.py`) so additional cloud providers can be added without rewriting detection, scoring, or correlation engines.

---

## 1. Credential Security Policy

- **Read-Only Default**: New connections default to `access_mode="read_only"`.
- **Root Prohibition**: Root accounts, `:root` AWS Role ARNs, and raw user passwords are rejected before storage (`validate_credential_policy()`).
- **Encrypted at Rest**: Credentials are encrypted via `EnvelopeCrypto` (`HKDF-SHA256` + `AES-256-GCM`) bound to `organization_id` via Associated Authenticated Data (`AAD`) and stored in `cloud_credentials`.
- **Never Exposed**: API responses and logs never return decrypted credentials or secrets.
- **Rotation & Revocation**: Supported via `POST /api/v1/cloud-accounts/{id}/rotate-credentials` and `POST /api/v1/cloud-accounts/{id}/revoke`.

---

## 2. Amazon Web Services (AWS)

**Adapter**: `AWSCloudAdapter` (`backend/app/adapters/cloud/aws.py`)

### Authentication Modes
1. **`iam_role` (Recommended)**: Cross-account `sts:AssumeRole` with `ExternalId` confused-deputy protection (`infra/terraform/aws-readonly-role/main.tf`).
2. **`access_keys`**: Scoped non-root IAM user access keys (for constrained lab environments).

### Discovered Services & Telemetry
- **IAM**: Account MFA summary, IAM Users (console login, MFA devices, access key ages, attached & inline policies), IAM Roles (trust policies, attached policies).
- **Storage & Encryption**: S3 buckets (ACLs, Public Access Block, bucket policy, SSE encryption, logging, versioning) and KMS customer-managed keys (rotation status).
- **Networking & Compute**: VPCs, Subnets (`MapPublicIpOnLaunch`), ENIs, Elastic IPs, Security Groups (ingress rules & ports), EC2 instances (IMDSv2 `HttpTokens`, IAM profiles, monitoring), EBS volumes, ELBv2 Load Balancers, API Gateway v2, Lambda functions, EKS clusters.
- **Databases**: RDS instances (public accessibility, storage encryption, IAM auth, backup retention).
- **Events & Native Findings**: CloudTrail (`describe_trails`, `get_trail_status`, `lookup_events`) and Amazon GuardDuty detectors/findings.

### Supported Remediation Actions
- `s3_block_public_access` (with rollback)
- `s3_enable_encryption`
- `ec2_enforce_imdsv2` (with rollback)
- `sg_restrict_ingress` (preview diff)
- `iam_revoke_access_key` (emergency dual-control)

---

## 3. Microsoft Azure

**Adapter**: `AzureCloudAdapter` (`backend/app/adapters/cloud/azure.py`)

### Authentication Modes
1. **`managed_identity` (Recommended on Azure hosts)**: Acquires ARM/Graph tokens from Azure host IMDS.
2. **`service_principal`**: Entra ID Application (`tenant_id`, `client_id`, `client_secret`) via `login.microsoftonline.com` (`infra/terraform/azure-service-principal/main.tf`).

### Discovered Services & Telemetry
- **ARM Resources**: Storage Accounts, Virtual Machines, Virtual Networks, Network Security Groups, Network Interfaces, Public IP Addresses, Load Balancers, Key Vaults, Azure SQL / PostgreSQL servers, AKS Clusters, Function Apps.
- **Entra ID**: Service Principals via Microsoft Graph (`graph.microsoft.com/v1.0/servicePrincipals`).
- **Events & Native Findings**: Azure Monitor Activity Logs (`Microsoft.Insights/eventtypes/management`) and Microsoft Defender for Cloud security alerts (`Microsoft.Security/alerts`).

### Supported Remediation Actions
- `azure_storage_disable_public_blob` (sets `allowBlobPublicAccess=false` and `supportsHttpsTrafficOnly=true`, with verification & rollback).

---

## 4. Google Cloud Platform (GCP)

**Adapter**: `GCPCloudAdapter` (`backend/app/adapters/cloud/gcp.py`)

### Authentication Modes
1. **`workload_identity` (Recommended on GKE/GCE)**: Uses GCP metadata token endpoint.
2. **`service_account`**: Scoped Service Account JSON key exchanging RS256-signed JWT assertions at `oauth2.googleapis.com/token` (`infra/terraform/gcp-workload-identity/main.tf`).

### Discovered Services & Telemetry
- **Cloud Storage**: Buckets, Uniform Bucket-Level Access, logging, retention policy, KMS key, IAM bindings (`allUsers` / `allAuthenticatedUsers`).
- **Compute & Networking**: Compute Engine aggregated VM instances, VPC Firewall rules.
- **IAM & Logging**: Project Service Accounts, Cloud Audit Logs (`cloudaudit.googleapis.com` via `logging.googleapis.com/v2/entries:list`), Security Command Center active findings.

### Supported Remediation Actions
- `gcs_enforce_uniform_access` (enforces `uniformBucketLevelAccess.enabled=true` with verification & rollback).
