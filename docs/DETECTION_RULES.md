# Detection Rules & Policy-as-Code

CloudSentinel combines **35 built-in deterministic rules** (`backend/app/engines/detection/catalog.py`), **6 OPA/Rego policy bundles** (`policies/rego/*.rego`), and **tenant-defined custom rules** (`POST /api/v1/rules`).

---

## 1. Built-in Rule Catalog (35 Rules)

### Storage Security
| Rule Code | Name | Provider | Severity | Auto-Remediation Action |
| :--- | :--- | :--- | :--- | :--- |
| `CS-AWS-S3-001` | Publicly Accessible AWS S3 Bucket | `aws` | Critical | `s3_block_public_access` |
| `CS-MULTI-STR-002` | Storage Bucket Missing Encryption at Rest | `multi` | High | `s3_enable_encryption` |
| `CS-MULTI-STR-003` | Storage Bucket Access Logging Disabled | `multi` | Medium | — |
| `CS-AWS-S3-004` | Storage Bucket Missing Versioning or Retention Policy | `aws` | Low | — |
| `CS-AZURE-STR-001` | Public Azure Blob Container Access Enabled | `azure` | Critical | `azure_storage_disable_public_blob` |
| `CS-AZURE-STR-002` | Azure Storage Account Does Not Enforce HTTPS | `azure` | High | `azure_storage_disable_public_blob` |
| `CS-GCP-GCS-001` | Publicly Accessible GCP Cloud Storage Bucket | `gcp` | Critical | `gcs_enforce_uniform_access` |
| `CS-GCP-GCS-002` | GCP Storage Bucket Missing Uniform Bucket-Level Access | `gcp` | Medium | `gcs_enforce_uniform_access` |

### Identity & Access Security
| Rule Code | Name | Provider | Severity | Auto-Remediation Action |
| :--- | :--- | :--- | :--- | :--- |
| `CS-AWS-IAM-001` | Overprivileged IAM Identity with Administrative Policy | `aws` | High | — |
| `CS-AWS-IAM-002` | IAM Inline Policy Grants Wildcard (`*:*`) Privileges | `aws` | Critical | — |
| `CS-AWS-IAM-003` | Publicly Assumable IAM Role Without Condition | `aws` | Critical | — |
| `CS-AWS-IAM-004` | Inactive IAM Access Key Older Than 90 Days | `aws` | Medium | `iam_revoke_access_key` |
| `CS-AWS-IAM-005` | IAM Console User Missing Multi-Factor Authentication | `aws` | High | — |
| `CS-AWS-IAM-006` | Dangerous External Trust Policy Without ExternalId | `aws` | High | — |
| `CS-MULTI-IAM-007` | Overprivileged Service Account Permissions | `multi` | High | — |

### Network Security
| Rule Code | Name | Provider | Severity | Auto-Remediation Action |
| :--- | :--- | :--- | :--- | :--- |
| `CS-MULTI-NET-001` | Publicly Exposed SSH Port (22) | `multi` | High | `sg_restrict_ingress` |
| `CS-MULTI-NET-002` | Publicly Exposed RDP Port (3389) | `multi` | Critical | `sg_restrict_ingress` |
| `CS-MULTI-NET-003` | Unrestricted Database Ports Exposed to Internet | `multi` | Critical | `sg_restrict_ingress` |
| `CS-MULTI-NET-004` | Overly Permissive Firewall Allow-All Ingress Rule | `multi` | Critical | `sg_restrict_ingress` |
| `CS-MULTI-NET-005` | Publicly Accessible Management Interface Ports | `multi` | High | `sg_restrict_ingress` |
| `CS-MULTI-NET-006` | Missing Network Segmentation / Auto-Public Subnet | `multi` | Medium | — |

### Compute Security
| Rule Code | Name | Provider | Severity | Auto-Remediation Action |
| :--- | :--- | :--- | :--- | :--- |
| `CS-MULTI-CMP-001` | Unencrypted Block Storage Volume | `multi` | High | — |
| `CS-MULTI-CMP-002` | Publicly Exposed Compute Instance with Attached Cloud Identity | `multi` | High | `ec2_enforce_imdsv2` |
| `CS-AWS-CMP-003` | EC2 Instance Permits Unrestricted IMDSv1 Metadata Access | `aws` | High | `ec2_enforce_imdsv2` |
| `CS-MULTI-CMP-004` | Compute Instance Missing Detailed Security Monitoring | `multi` | Low | — |
| `CS-MULTI-CMP-005` | Unsupported / Deprecated Serverless Runtime | `multi` | Medium | — |
| `CS-MULTI-CMP-006` | Publicly Exposed Kubernetes Control Plane Endpoint | `multi` | Critical | — |

### Database Security
| Rule Code | Name | Provider | Severity | Auto-Remediation Action |
| :--- | :--- | :--- | :--- | :--- |
| `CS-MULTI-DB-001` | Publicly Accessible Database Endpoint | `multi` | Critical | — |
| `CS-MULTI-DB-002` | Database Missing Encryption at Rest | `multi` | High | — |
| `CS-MULTI-DB-003` | Database Weak Authentication / Transport Configuration | `multi` | Medium | — |
| `CS-MULTI-DB-004` | Database Missing Automated Backups or Short Retention | `multi` | Medium | — |

### Logging & Monitoring
| Rule Code | Name | Provider | Severity | Auto-Remediation Action |
| :--- | :--- | :--- | :--- | :--- |
| `CS-MULTI-LOG-001` | Cloud Audit Logging Disabled | `multi` | Critical | — |
| `CS-AWS-LOG-002` | CloudTrail Not Multi-Region or Log Validation Disabled | `aws` | High | — |
| `CS-MULTI-LOG-003` | Insufficient Security Log Retention Period | `multi` | Medium | — |
| `CS-MULTI-LOG-004` | KMS Encryption Key Rotation Disabled | `multi` | Medium | — |

---

## 2. OPA / Rego Policy Bundles (`policies/rego/`)

- `storage_security.rego` (`package cloudsentinel.storage`)
- `iam_security.rego` (`package cloudsentinel.iam`)
- `network_security.rego` (`package cloudsentinel.network`)
- `compute_security.rego` (`package cloudsentinel.compute`)
- `database_security.rego` (`package cloudsentinel.database`)
- `logging_monitoring.rego` (`package cloudsentinel.logging`)

When `OPA_URL` is configured and reachable, `OPAClient` evaluates policies remotely; if OPA is unavailable, it logs a warning and falls back to the deterministic embedded evaluator so posture scanning never stalls.

---

## 3. Custom Rules Without Code Changes

### Safe Declarative AST Rules (`evaluation_mode: "ast"`)
Evaluated by `backend/app/engines/detection/ast_eval.py` without `eval()` or `exec()`. Supported operators: `eq`, `neq`, `in`, `contains`, `gt`, `lt`, `exists`, plus logical combinators `all` / `any` / `not`.

Example payload for `POST /api/v1/rules`:
```json
{
  "rule_code": "CUSTOM-STR-099",
  "name": "Require Owner Tag on Storage Buckets",
  "description": "All storage buckets must specify an Owner tag in ownership metadata.",
  "provider": "multi",
  "affected_resource_types": ["storage_bucket"],
  "risk_category": "storage",
  "severity": "medium",
  "evaluation_mode": "ast",
  "condition_ast": {
    "not": {
      "field": "ownership_metadata.tags.Owner",
      "op": "exists"
    }
  },
  "remediation_instructions": "Add an Owner ownership tag to the storage bucket.",
  "standards_mappings": [{"framework": "CIS", "control": "Tagging-1"}]
}
```
