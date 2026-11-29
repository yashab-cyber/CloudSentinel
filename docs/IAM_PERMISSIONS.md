# IAM Permission Requirements

CloudSentinel enforces **least-privilege, read-only cloud access by default**. Write permissions should **never** be attached unless an organization explicitly authorizes live remediation for specific accounts.

---

## 1. AWS Read-Only Baseline

Attach the AWS managed policy **`arn:aws:iam::aws:policy/SecurityAudit`** to a cross-account IAM Role (or deploy `infra/terraform/aws-readonly-role/main.tf`), or use this minimal custom policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudSentinelReadOnlyDiscovery",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "iam:GetAccountSummary",
        "iam:ListUsers",
        "iam:ListRoles",
        "iam:GetLoginProfile",
        "iam:ListMFADevices",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:GetUserPolicy",
        "iam:ListAttachedRolePolicies",
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketLogging",
        "s3:GetBucketVersioning",
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVolumes",
        "ec2:DescribeAddresses",
        "ec2:DescribeNetworkInterfaces",
        "rds:DescribeDBInstances",
        "eks:ListClusters",
        "eks:DescribeCluster",
        "lambda:ListFunctions",
        "elbv2:DescribeLoadBalancers",
        "apigatewayv2:GetApis",
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:LookupEvents",
        "guardduty:ListDetectors",
        "guardduty:ListFindings",
        "guardduty:GetFindings"
      ],
      "Resource": "*"
    }
  ]
}
```

### Optional AWS Write Permissions (Only if Live Remediation Is Enabled)
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudSentinelControlledRemediation",
      "Effect": "Allow",
      "Action": [
        "s3:PutBucketPublicAccessBlock",
        "s3:PutEncryptionConfiguration",
        "ec2:ModifyInstanceMetadataOptions",
        "iam:UpdateAccessKey"
      ],
      "Resource": "*"
    }
  ]
}
```

> **Prohibited**: Never connect AWS root credentials or role ARNs containing `:root`. `AWSCloudAdapter` rejects them automatically.

---

## 2. Microsoft Azure Read-Only Baseline

Assign the following built-in Azure RBAC roles on the target Subscription (`infra/terraform/azure-service-principal/main.tf`):
- **Reader** (ARM resource discovery & Azure Activity Logs)
- **Security Reader** (Microsoft Defender for Cloud security alerts)
- **Optional Microsoft Graph API Permission**: `Application.Read.All` (Application permission) for Entra ID Service Principal inventory.

### Optional Azure Write Permissions
- `Microsoft.Storage/storageAccounts/write` (scoped to target resource group) only when authorizing `azure_storage_disable_public_blob`.

---

## 3. Google Cloud Platform (GCP) Read-Only Baseline

Assign the following IAM roles at the GCP Project level (`infra/terraform/gcp-workload-identity/main.tf`):
- `roles/iam.securityReviewer`
- `roles/viewer`
- `roles/logging.viewer`
- `roles/securitycenter.findingsViewer` (when Security Command Center is enabled)

### Optional GCP Write Permissions
- `storage.buckets.update` (via custom role) only when authorizing `gcs_enforce_uniform_access`.
