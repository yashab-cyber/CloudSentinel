"""Comprehensive built-in cloud security misconfiguration rule catalog."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(slots=True)
class BuiltinRuleSpec:
    rule_code: str
    name: str
    description: str
    provider: str  # aws | azure | gcp | multi
    affected_resource_types: list[str]
    risk_category: str  # storage | iam | network | compute | database | logging
    severity: str
    remediation_instructions: str
    remediation_action_type: str | None
    standards_mappings: list[dict[str, str]]
    evaluator: Callable[[dict[str, Any]], tuple[bool, dict[str, Any]]]
    exploitability: float = 0.7
    exposure_level: float = 0.6
    privilege_impact: float = 0.5
    data_sensitivity: float = 0.5
    business_impact: float = 0.6
    rego_package: str | None = None


def _std(framework: str, control: str) -> dict[str, str]:
    return {"framework": framework, "control": control}


def _days_old(iso_str: str | None) -> float | None:
    if not iso_str:
        return None
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0
    except ValueError:
        return None


def _ingress_port_exposed(doc: dict[str, Any], target_ports: set[int]) -> list[dict[str, Any]]:
    cfg = doc.get("configuration", {})
    matches: list[dict[str, Any]] = []
    # AWS / normalized ingress_rules
    for rule in cfg.get("ingress_rules", []):
        cidrs = [c for c in rule.get("cidrs", []) if c in ("0.0.0.0/0", "::/0", "*")]
        if not cidrs:
            continue
        fp = rule.get("from_port")
        tp = rule.get("to_port")
        proto = str(rule.get("protocol", "")).lower()
        if proto in ("-1", "all", "*"):
            matches.append({"rule": rule, "cidrs": cidrs, "matched_ports": sorted(target_ports)})
            continue
        if fp is not None and tp is not None:
            hit = [p for p in sorted(target_ports) if int(fp) <= p <= int(tp)]
            if hit:
                matches.append({"rule": rule, "cidrs": cidrs, "matched_ports": hit})
    # Azure NSG securityRules
    for sr in cfg.get("securityRules", []):
        props = sr.get("properties", {})
        if (
            props.get("direction") == "Inbound"
            and props.get("access") == "Allow"
            and props.get("sourceAddressPrefix") in ("*", "0.0.0.0/0", "Internet")
        ):
            port_str = str(props.get("destinationPortRange", ""))
            if port_str == "*":
                matches.append({"rule": props, "matched_ports": sorted(target_ports)})
            elif port_str.isdigit() and int(port_str) in target_ports:
                matches.append({"rule": props, "matched_ports": [int(port_str)]})
    # GCP Firewall allowed
    if (
        cfg.get("direction") == "INGRESS"
        and not cfg.get("disabled", False)
        and any(r in ("0.0.0.0/0", "::/0") for r in cfg.get("source_ranges", []))
    ):
        for allow in cfg.get("allowed", []):
            ports = allow.get("ports") or []
            if not ports:
                matches.append({"rule": allow, "matched_ports": sorted(target_ports)})
            else:
                for pspec in ports:
                    if "-" in str(pspec):
                        lo, hi = str(pspec).split("-", 1)
                        hit = [p for p in sorted(target_ports) if int(lo) <= p <= int(hi)]
                        if hit:
                            matches.append({"rule": allow, "matched_ports": hit})
                    elif str(pspec).isdigit() and int(pspec) in target_ports:
                        matches.append({"rule": allow, "matched_ports": [int(pspec)]})
    return matches


# ---------------------------------------------------------------------------
# Storage Security Rules
# ---------------------------------------------------------------------------

def _eval_aws_s3_public(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    pab = cfg.get("public_access_block", {})
    acl_pub = bool(cfg.get("acl_public"))
    pol_pub = any(
        s.get("Effect") == "Allow" and s.get("Principal") in ("*", {"AWS": "*"})
        for s in cfg.get("bucket_policy", {}).get("Statement", [])
    )
    missing_pab = not (
        pab.get("BlockPublicAcls")
        and pab.get("IgnorePublicAcls")
        and pab.get("BlockPublicPolicy")
        and pab.get("RestrictPublicBuckets")
    )
    failed = bool(doc.get("is_public") or acl_pub or pol_pub or missing_pab)
    return failed, {"acl_public": acl_pub, "policy_public": pol_pub, "public_access_block": pab}


def _eval_bucket_encryption(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("encryption_enabled") is False
    return failed, {"encryption_enabled": cfg.get("encryption_enabled")}


def _eval_bucket_logging(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("logging_enabled") is False
    return failed, {"logging_enabled": cfg.get("logging_enabled")}


def _eval_s3_retention(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    ver = cfg.get("versioning_status", "Disabled")
    failed = ver != "Enabled" and not cfg.get("retention_policy")
    return failed, {"versioning_status": ver, "retention_policy": cfg.get("retention_policy")}


def _eval_azure_storage_public(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = bool(cfg.get("allowBlobPublicAccess", True))
    return failed, {"allowBlobPublicAccess": cfg.get("allowBlobPublicAccess")}


def _eval_azure_storage_https(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("https_only") is False or cfg.get("supportsHttpsTrafficOnly") is False
    return failed, {"https_only": cfg.get("https_only")}


def _eval_gcp_gcs_public(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    bindings = cfg.get("iam_bindings", [])
    pub_bindings = [
        b for b in bindings if {"allUsers", "allAuthenticatedUsers"}.intersection(b.get("members", []))
    ]
    failed = bool(doc.get("is_public") or pub_bindings)
    return failed, {"public_bindings": pub_bindings}


def _eval_gcp_gcs_uniform(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("uniform_bucket_level_access") is False
    return failed, {"uniform_bucket_level_access": cfg.get("uniform_bucket_level_access")}


# ---------------------------------------------------------------------------
# Identity & Access Security Rules
# ---------------------------------------------------------------------------

def _eval_iam_admin(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = bool(cfg.get("has_admin_policy"))
    return failed, {"attached_policies": cfg.get("attached_policies", [])}


def _eval_iam_wildcard(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    wildcard_stmts = []
    for pdoc in cfg.get("inline_policies", []):
        for stmt in pdoc.get("Statement", []):
            if stmt.get("Effect") == "Allow":
                actions = stmt.get("Action", [])
                actions = [actions] if isinstance(actions, str) else actions
                resources = stmt.get("Resource", [])
                resources = [resources] if isinstance(resources, str) else resources
                if ("*" in actions or "*:*" in actions) and "*" in resources:
                    wildcard_stmts.append(stmt)
    return len(wildcard_stmts) > 0, {"wildcard_statements": wildcard_stmts}


def _eval_role_public_assume(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    trust = cfg.get("trust_policy", {})
    risky = []
    for stmt in trust.get("Statement", []):
        if stmt.get("Effect") == "Allow":
            principal = stmt.get("Principal")
            if principal == "*" or principal == {"AWS": "*"}:
                if not stmt.get("Condition"):
                    risky.append(stmt)
    return len(risky) > 0, {"risky_trust_statements": risky}


def _eval_role_dangerous_trust(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    trust = cfg.get("trust_policy", {})
    risky = []
    for stmt in trust.get("Statement", []):
        if stmt.get("Effect") == "Allow":
            principal = stmt.get("Principal", {})
            if isinstance(principal, dict) and "AWS" in principal and not stmt.get("Condition"):
                aws_p = str(principal["AWS"])
                if ":root" in aws_p:
                    risky.append(stmt)
    return len(risky) > 0, {"unconditioned_external_trust": risky}


def _eval_inactive_credentials(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    stale = []
    for key in cfg.get("access_keys", []):
        if key.get("status") != "Active":
            continue
        age = _days_old(key.get("last_used_date") or key.get("create_date"))
        if age is not None and age > 90.0:
            stale.append({"access_key_id": key.get("access_key_id"), "inactive_days": round(age, 1)})
    return len(stale) > 0, {"stale_access_keys": stale}


def _eval_missing_mfa(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = bool(cfg.get("has_console_access")) and not bool(cfg.get("mfa_enabled"))
    return failed, {"has_console_access": cfg.get("has_console_access"), "mfa_enabled": cfg.get("mfa_enabled")}


def _eval_service_account_risk(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    roles = cfg.get("roles", [])
    risky_roles = [r for r in roles if any(k in str(r).lower() for k in ("owner", "editor", "admin", "contributor"))]
    failed = bool(risky_roles) or bool(cfg.get("has_user_managed_keys_over_90d"))
    return failed, {"risky_roles": risky_roles, "config": cfg}


# ---------------------------------------------------------------------------
# Network Security Rules
# ---------------------------------------------------------------------------

def _eval_open_ssh(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    hits = _ingress_port_exposed(doc, {22})
    return len(hits) > 0, {"exposed_ssh_rules": hits}


def _eval_open_rdp(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    hits = _ingress_port_exposed(doc, {3389})
    return len(hits) > 0, {"exposed_rdp_rules": hits}


def _eval_open_db_ports(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    hits = _ingress_port_exposed(doc, {3306, 5432, 1433, 27017, 6379, 1521})
    return len(hits) > 0, {"exposed_db_rules": hits}


def _eval_permissive_all_ports(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    hits = []
    for rule in cfg.get("ingress_rules", []):
        cidrs = [c for c in rule.get("cidrs", []) if c in ("0.0.0.0/0", "::/0")]
        if cidrs and (str(rule.get("protocol")) in ("-1", "all") or (rule.get("from_port") == 0 and rule.get("to_port") == 65535)):
            hits.append(rule)
    return len(hits) > 0, {"allow_all_rules": hits}


def _eval_mgmt_ports(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    hits = _ingress_port_exposed(doc, {6443, 8080, 9090, 9200, 2375, 2376})
    return len(hits) > 0, {"exposed_management_rules": hits}


def _eval_network_segmentation(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = bool(cfg.get("is_default") or cfg.get("map_public_ip_on_launch"))
    return failed, {"is_default": cfg.get("is_default"), "map_public_ip_on_launch": cfg.get("map_public_ip_on_launch")}


# ---------------------------------------------------------------------------
# Compute Security Rules
# ---------------------------------------------------------------------------

def _eval_unencrypted_volume(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("encrypted") is False
    return failed, {"encrypted": cfg.get("encrypted")}


def _eval_public_vm_privileged(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    has_pub = bool(doc.get("is_public") or cfg.get("public_ip"))
    has_role = bool(cfg.get("iam_instance_profile") or cfg.get("service_accounts"))
    return has_pub and has_role, {"public_ip": cfg.get("public_ip"), "identity": cfg.get("iam_instance_profile") or cfg.get("service_accounts")}


def _eval_imdsv1(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("http_endpoint", "enabled") == "enabled" and cfg.get("imdsv2_required") is False
    return failed, {"imdsv2_required": cfg.get("imdsv2_required")}


def _eval_vm_monitoring(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("monitoring_enabled") is False
    return failed, {"monitoring_enabled": cfg.get("monitoring_enabled")}


def _eval_k8s_public_endpoint(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    cidrs = cfg.get("public_access_cidrs", [])
    failed = bool(cfg.get("endpoint_public_access")) and ("0.0.0.0/0" in cidrs or not cidrs)
    return failed, {"endpoint_public_access": cfg.get("endpoint_public_access"), "public_access_cidrs": cidrs}


def _eval_deprecated_runtime(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    rt = str(cfg.get("runtime", "")).lower()
    deprecated = {"python3.7", "python3.8", "nodejs14.x", "nodejs16.x", "dotnetcore3.1", "ruby2.7"}
    return rt in deprecated, {"runtime": rt}


# ---------------------------------------------------------------------------
# Database Security Rules
# ---------------------------------------------------------------------------

def _eval_db_public(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = bool(cfg.get("publicly_accessible") or doc.get("is_public"))
    return failed, {"publicly_accessible": cfg.get("publicly_accessible")}


def _eval_db_unencrypted(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("storage_encrypted") is False
    return failed, {"storage_encrypted": cfg.get("storage_encrypted")}


def _eval_db_weak_auth(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("iam_database_authentication_enabled") is False or cfg.get("ssl_enforced") is False
    return failed, {
        "iam_database_authentication_enabled": cfg.get("iam_database_authentication_enabled"),
        "ssl_enforced": cfg.get("ssl_enforced"),
    }


def _eval_db_backups(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    ret = cfg.get("backup_retention_period")
    failed = ret is not None and int(ret) < 7
    return failed, {"backup_retention_period": ret}


# ---------------------------------------------------------------------------
# Logging & Monitoring Rules
# ---------------------------------------------------------------------------

def _eval_audit_logging_disabled(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("logging_enabled") is False
    return failed, {"logging_enabled": cfg.get("logging_enabled"), "trail_count": cfg.get("trail_count")}


def _eval_cloudtrail_integrity(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("multi_region") is False or cfg.get("log_file_validation_enabled") is False
    return failed, {
        "multi_region": cfg.get("multi_region"),
        "log_file_validation_enabled": cfg.get("log_file_validation_enabled"),
    }


def _eval_log_retention(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    days = cfg.get("retention_days")
    failed = days is not None and int(days) < 90
    return failed, {"retention_days": days}


def _eval_kms_rotation(doc: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    cfg = doc.get("configuration", {})
    failed = cfg.get("rotation_enabled") is False
    return failed, {"rotation_enabled": cfg.get("rotation_enabled")}


# ---------------------------------------------------------------------------
# Master Rule Catalog
# ---------------------------------------------------------------------------

BUILTIN_RULES: list[BuiltinRuleSpec] = [
    BuiltinRuleSpec(
        rule_code="CS-AWS-S3-001",
        name="Publicly Accessible AWS S3 Bucket",
        description="S3 bucket permits public access via ACLs, bucket policy, or missing Public Access Block.",
        provider="aws",
        affected_resource_types=["storage_bucket"],
        risk_category="storage",
        severity="critical",
        remediation_instructions="Enable all four S3 Block Public Access settings and remove public bucket ACLs/policies.",
        remediation_action_type="s3_block_public_access",
        standards_mappings=[
            _std("CIS", "AWS-2.1.5"), _std("NIST_CSF", "PR.DS-1"), _std("NIST_800_53", "AC-3"),
            _std("ISO_27001", "A.8.3"), _std("SOC2", "CC6.1"), _std("PCI_DSS", "7.2"), _std("GDPR", "Art.32"),
        ],
        evaluator=_eval_aws_s3_public,
        exploitability=0.95, exposure_level=1.0, privilege_impact=0.4, data_sensitivity=0.9, business_impact=0.95,
        rego_package="cloudsentinel.storage",
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-STR-002",
        name="Storage Bucket Missing Encryption at Rest",
        description="Cloud storage bucket does not enforce default server-side encryption.",
        provider="multi",
        affected_resource_types=["storage_bucket"],
        risk_category="storage",
        severity="high",
        remediation_instructions="Enable default server-side encryption using AES-256 or customer-managed KMS keys.",
        remediation_action_type="s3_enable_encryption",
        standards_mappings=[
            _std("CIS", "AWS-2.1.1"), _std("NIST_CSF", "PR.DS-1"), _std("NIST_800_53", "SC-28"),
            _std("ISO_27001", "A.8.24"), _std("SOC2", "CC6.7"), _std("PCI_DSS", "3.5"), _std("GDPR", "Art.32"),
        ],
        evaluator=_eval_bucket_encryption,
        exploitability=0.5, exposure_level=0.5, data_sensitivity=0.9, business_impact=0.8,
        rego_package="cloudsentinel.storage",
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-STR-003",
        name="Storage Bucket Access Logging Disabled",
        description="Server access logging is not enabled on the storage bucket.",
        provider="multi",
        affected_resource_types=["storage_bucket"],
        risk_category="storage",
        severity="medium",
        remediation_instructions="Configure server access logging to a dedicated immutable audit bucket.",
        remediation_action_type=None,
        standards_mappings=[
            _std("CIS", "AWS-2.1.3"), _std("NIST_CSF", "DE.CM-7"), _std("NIST_800_53", "AU-2"),
            _std("ISO_27001", "A.8.15"), _std("SOC2", "CC7.2"), _std("PCI_DSS", "10.2"),
        ],
        evaluator=_eval_bucket_logging,
        exploitability=0.35, exposure_level=0.3, data_sensitivity=0.6, business_impact=0.5,
        rego_package="cloudsentinel.storage",
    ),
    BuiltinRuleSpec(
        rule_code="CS-AWS-S3-004",
        name="Storage Bucket Missing Versioning or Retention Policy",
        description="Storage bucket lacks versioning or object retention, increasing ransomware and deletion risk.",
        provider="aws",
        affected_resource_types=["storage_bucket"],
        risk_category="storage",
        severity="low",
        remediation_instructions="Enable bucket versioning and object lock/lifecycle retention policies.",
        remediation_action_type=None,
        standards_mappings=[_std("NIST_CSF", "PR.IP-4"), _std("ISO_27001", "A.8.13"), _std("SOC2", "A1.2")],
        evaluator=_eval_s3_retention,
        exploitability=0.3, exposure_level=0.2, data_sensitivity=0.5, business_impact=0.45,
    ),
    BuiltinRuleSpec(
        rule_code="CS-AZURE-STR-001",
        name="Public Azure Blob Container Access Enabled",
        description="Azure Storage account allows anonymous public blob access.",
        provider="azure",
        affected_resource_types=["storage_bucket"],
        risk_category="storage",
        severity="critical",
        remediation_instructions="Set allowBlobPublicAccess to false on the Azure Storage account.",
        remediation_action_type="azure_storage_disable_public_blob",
        standards_mappings=[
            _std("CIS", "Azure-3.15"), _std("NIST_CSF", "PR.DS-1"), _std("ISO_27001", "A.8.3"),
            _std("PCI_DSS", "7.2"), _std("GDPR", "Art.32"),
        ],
        evaluator=_eval_azure_storage_public,
        exploitability=0.9, exposure_level=1.0, data_sensitivity=0.9, business_impact=0.9,
    ),
    BuiltinRuleSpec(
        rule_code="CS-AZURE-STR-002",
        name="Azure Storage Account Does Not Enforce HTTPS",
        description="Azure Storage account permits unencrypted HTTP transport.",
        provider="azure",
        affected_resource_types=["storage_bucket"],
        risk_category="storage",
        severity="high",
        remediation_instructions="Enable supportsHttpsTrafficOnly=true on the Azure Storage account.",
        remediation_action_type="azure_storage_disable_public_blob",
        standards_mappings=[_std("CIS", "Azure-3.1"), _std("NIST_800_53", "SC-8"), _std("PCI_DSS", "4.2")],
        evaluator=_eval_azure_storage_https,
    ),
    BuiltinRuleSpec(
        rule_code="CS-GCP-GCS-001",
        name="Publicly Accessible GCP Cloud Storage Bucket",
        description="GCP Storage bucket grants access to allUsers or allAuthenticatedUsers.",
        provider="gcp",
        affected_resource_types=["storage_bucket"],
        risk_category="storage",
        severity="critical",
        remediation_instructions="Remove allUsers/allAuthenticatedUsers IAM bindings and enable Uniform Bucket-Level Access.",
        remediation_action_type="gcs_enforce_uniform_access",
        standards_mappings=[
            _std("CIS", "GCP-5.1"), _std("NIST_CSF", "PR.DS-1"), _std("ISO_27001", "A.8.3"), _std("GDPR", "Art.32")
        ],
        evaluator=_eval_gcp_gcs_public,
        exploitability=0.95, exposure_level=1.0, data_sensitivity=0.9, business_impact=0.95,
    ),
    BuiltinRuleSpec(
        rule_code="CS-GCP-GCS-002",
        name="GCP Storage Bucket Missing Uniform Bucket-Level Access",
        description="Legacy per-object ACLs remain active on GCP storage bucket.",
        provider="gcp",
        affected_resource_types=["storage_bucket"],
        risk_category="storage",
        severity="medium",
        remediation_instructions="Enable uniformBucketLevelAccess on the Cloud Storage bucket.",
        remediation_action_type="gcs_enforce_uniform_access",
        standards_mappings=[_std("CIS", "GCP-5.2"), _std("NIST_800_53", "AC-3")],
        evaluator=_eval_gcp_gcs_uniform,
    ),
    BuiltinRuleSpec(
        rule_code="CS-AWS-IAM-001",
        name="Overprivileged IAM Identity with Administrative Policy",
        description="IAM user or role directly attaches AdministratorAccess or full administrative privileges.",
        provider="aws",
        affected_resource_types=["iam_user", "iam_role"],
        risk_category="iam",
        severity="high",
        remediation_instructions="Apply least-privilege scoped IAM policies and require temporary role assumption.",
        remediation_action_type=None,
        standards_mappings=[
            _std("CIS", "AWS-1.16"), _std("NIST_CSF", "PR.AC-4"), _std("NIST_800_53", "AC-6"),
            _std("ISO_27001", "A.5.15"), _std("SOC2", "CC6.3"), _std("PCI_DSS", "7.2"),
        ],
        evaluator=_eval_iam_admin,
        exploitability=0.75, privilege_impact=1.0, business_impact=0.9,
    ),
    BuiltinRuleSpec(
        rule_code="CS-AWS-IAM-002",
        name="IAM Inline Policy Grants Wildcard (*:*) Privileges",
        description="Inline IAM policy permits all actions across all resources.",
        provider="aws",
        affected_resource_types=["iam_user", "iam_role"],
        risk_category="iam",
        severity="critical",
        remediation_instructions="Replace wildcard Action='*' and Resource='*' with granular actions and resource ARNs.",
        remediation_action_type=None,
        standards_mappings=[
            _std("CIS", "AWS-1.16"), _std("NIST_800_53", "AC-6"), _std("SOC2", "CC6.3"), _std("PCI_DSS", "7.1")
        ],
        evaluator=_eval_iam_wildcard,
        exploitability=0.85, privilege_impact=1.0, business_impact=0.95,
    ),
    BuiltinRuleSpec(
        rule_code="CS-AWS-IAM-003",
        name="Publicly Assumable IAM Role Without Condition",
        description="IAM role trust policy specifies Principal='*' without restricting conditions.",
        provider="aws",
        affected_resource_types=["iam_role"],
        risk_category="iam",
        severity="critical",
        remediation_instructions="Restrict AssumeRole Trust Policy Principal to explicit AWS accounts/services and enforce sts:ExternalId.",
        remediation_action_type=None,
        standards_mappings=[_std("NIST_CSF", "PR.AC-1"), _std("NIST_800_53", "AC-3"), _std("ISO_27001", "A.5.15")],
        evaluator=_eval_role_public_assume,
        exploitability=0.95, exposure_level=1.0, privilege_impact=0.95, business_impact=0.95,
        rego_package="cloudsentinel.iam",
    ),
    BuiltinRuleSpec(
        rule_code="CS-AWS-IAM-004",
        name="Inactive IAM Access Key Older Than 90 Days",
        description="Active IAM access key has not been rotated or used in over 90 days.",
        provider="aws",
        affected_resource_types=["iam_user"],
        risk_category="iam",
        severity="medium",
        remediation_instructions="Deactivate and delete unused IAM access keys; migrate workloads to IAM roles.",
        remediation_action_type="iam_revoke_access_key",
        standards_mappings=[_std("CIS", "AWS-1.12"), _std("NIST_800_53", "IA-5"), _std("PCI_DSS", "8.3")],
        evaluator=_eval_inactive_credentials,
    ),
    BuiltinRuleSpec(
        rule_code="CS-AWS-IAM-005",
        name="IAM Console User Missing Multi-Factor Authentication",
        description="IAM user with console password lacks an active MFA device.",
        provider="aws",
        affected_resource_types=["iam_user"],
        risk_category="iam",
        severity="high",
        remediation_instructions="Require hardware or virtual MFA for all IAM console users.",
        remediation_action_type=None,
        standards_mappings=[
            _std("CIS", "AWS-1.10"), _std("NIST_CSF", "PR.AC-7"), _std("NIST_800_53", "IA-2"),
            _std("ISO_27001", "A.8.5"), _std("SOC2", "CC6.1"), _std("PCI_DSS", "8.4"),
        ],
        evaluator=_eval_missing_mfa,
        exploitability=0.85, privilege_impact=0.85,
        rego_package="cloudsentinel.iam",
    ),
    BuiltinRuleSpec(
        rule_code="CS-AWS-IAM-006",
        name="Dangerous External Trust Policy Without ExternalId",
        description="IAM role trusts an external account root principal without an ExternalId or MFA condition.",
        provider="aws",
        affected_resource_types=["iam_role"],
        risk_category="iam",
        severity="high",
        remediation_instructions="Add sts:ExternalId or explicit principal ARN conditions to cross-account trust policies.",
        remediation_action_type=None,
        standards_mappings=[_std("NIST_800_53", "AC-3"), _std("SOC2", "CC6.2")],
        evaluator=_eval_role_dangerous_trust,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-IAM-007",
        name="Overprivileged Service Account Permissions",
        description="Cloud service account or service principal holds broad Owner/Editor/Admin privileges.",
        provider="multi",
        affected_resource_types=["service_account"],
        risk_category="iam",
        severity="high",
        remediation_instructions="Scope service account IAM bindings to minimal workload permissions.",
        remediation_action_type=None,
        standards_mappings=[_std("CIS", "GCP-1.4"), _std("NIST_800_53", "AC-6"), _std("ISO_27001", "A.5.15")],
        evaluator=_eval_service_account_risk,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-NET-001",
        name="Publicly Exposed SSH Port (22)",
        description="Security group or firewall permits inbound SSH (TCP 22) from 0.0.0.0/0 or ::/0.",
        provider="multi",
        affected_resource_types=["security_group", "firewall"],
        risk_category="network",
        severity="high",
        remediation_instructions="Restrict SSH access to corporate VPN/bastion CIDRs or use Session Manager / IAP.",
        remediation_action_type="sg_restrict_ingress",
        standards_mappings=[
            _std("CIS", "AWS-5.2"), _std("NIST_CSF", "PR.AC-5"), _std("NIST_800_53", "SC-7"),
            _std("ISO_27001", "A.8.20"), _std("PCI_DSS", "1.3"),
        ],
        evaluator=_eval_open_ssh,
        exploitability=0.9, exposure_level=1.0, business_impact=0.8,
        rego_package="cloudsentinel.network",
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-NET-002",
        name="Publicly Exposed RDP Port (3389)",
        description="Security group or firewall permits inbound RDP (TCP 3389) from the public internet.",
        provider="multi",
        affected_resource_types=["security_group", "firewall"],
        risk_category="network",
        severity="critical",
        remediation_instructions="Revoke 0.0.0.0/0 TCP 3389 ingress and require VPN or bastion jump hosts.",
        remediation_action_type="sg_restrict_ingress",
        standards_mappings=[
            _std("CIS", "AWS-5.3"), _std("NIST_800_53", "SC-7"), _std("PCI_DSS", "1.3"), _std("SOC2", "CC6.6")
        ],
        evaluator=_eval_open_rdp,
        exploitability=0.95, exposure_level=1.0, business_impact=0.9,
        rego_package="cloudsentinel.network",
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-NET-003",
        name="Unrestricted Database Ports Exposed to Internet",
        description="Database ports (3306, 5432, 1433, 27017, 6379) are open to 0.0.0.0/0 or ::/0.",
        provider="multi",
        affected_resource_types=["security_group", "firewall"],
        risk_category="network",
        severity="critical",
        remediation_instructions="Restrict database port ingress strictly to application subnet security groups.",
        remediation_action_type="sg_restrict_ingress",
        standards_mappings=[
            _std("NIST_CSF", "PR.AC-5"), _std("NIST_800_53", "SC-7"), _std("PCI_DSS", "1.3"), _std("GDPR", "Art.32")
        ],
        evaluator=_eval_open_db_ports,
        exploitability=0.95, exposure_level=1.0, data_sensitivity=0.95, business_impact=0.95,
        rego_package="cloudsentinel.network",
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-NET-004",
        name="Overly Permissive Firewall Allow-All Ingress Rule",
        description="Firewall/Security Group allows all inbound protocols and ports from 0.0.0.0/0.",
        provider="multi",
        affected_resource_types=["security_group", "firewall"],
        risk_category="network",
        severity="critical",
        remediation_instructions="Remove allow-all 0.0.0.0/0 ingress rules and allowlist explicit required ports.",
        remediation_action_type="sg_restrict_ingress",
        standards_mappings=[_std("CIS", "AWS-5.4"), _std("NIST_800_53", "SC-7"), _std("ISO_27001", "A.8.22")],
        evaluator=_eval_permissive_all_ports,
        exploitability=0.95, exposure_level=1.0, business_impact=0.95,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-NET-005",
        name="Publicly Accessible Management Interface Ports",
        description="Management ports (6443, 8080, 9090, 9200, 2375) are exposed to the internet.",
        provider="multi",
        affected_resource_types=["security_group", "firewall"],
        risk_category="network",
        severity="high",
        remediation_instructions="Restrict administrative and control-plane ports to private VPC/VPN ranges.",
        remediation_action_type="sg_restrict_ingress",
        standards_mappings=[_std("NIST_800_53", "SC-7"), _std("SOC2", "CC6.6")],
        evaluator=_eval_mgmt_ports,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-NET-006",
        name="Missing Network Segmentation / Auto-Public Subnet",
        description="Default VPC or auto-assign public IP subnet weakens network isolation boundaries.",
        provider="multi",
        affected_resource_types=["virtual_network", "subnet"],
        risk_category="network",
        severity="medium",
        remediation_instructions="Deploy workloads into segmented private VPC subnets and disable auto-assign public IP.",
        remediation_action_type=None,
        standards_mappings=[_std("CIS", "AWS-5.1"), _std("NIST_800_53", "SC-7"), _std("PCI_DSS", "1.2")],
        evaluator=_eval_network_segmentation,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-CMP-001",
        name="Unencrypted Block Storage Volume",
        description="Compute block volume / EBS disk does not have encryption at rest enabled.",
        provider="multi",
        affected_resource_types=["block_volume"],
        risk_category="compute",
        severity="high",
        remediation_instructions="Enable default EBS/disk encryption and migrate unencrypted volumes via encrypted snapshots.",
        remediation_action_type=None,
        standards_mappings=[_std("CIS", "AWS-2.2.1"), _std("NIST_800_53", "SC-28"), _std("GDPR", "Art.32")],
        evaluator=_eval_unencrypted_volume,
        rego_package="cloudsentinel.compute",
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-CMP-002",
        name="Publicly Exposed Compute Instance with Attached Cloud Identity",
        description="Publicly reachable VM carries an IAM instance profile or service account.",
        provider="multi",
        affected_resource_types=["vm"],
        risk_category="compute",
        severity="high",
        remediation_instructions="Move compute instance to a private subnet behind a load balancer and enforce IMDSv2.",
        remediation_action_type="ec2_enforce_imdsv2",
        standards_mappings=[_std("NIST_CSF", "PR.AC-5"), _std("ISO_27001", "A.8.20")],
        evaluator=_eval_public_vm_privileged,
    ),
    BuiltinRuleSpec(
        rule_code="CS-AWS-CMP-003",
        name="EC2 Instance Permits Unrestricted IMDSv1 Metadata Access",
        description="EC2 instance metadata service allows IMDSv1 without session-oriented HttpTokens=required.",
        provider="aws",
        affected_resource_types=["vm"],
        risk_category="compute",
        severity="high",
        remediation_instructions="Enforce IMDSv2 by setting HttpTokens=required on EC2 metadata options.",
        remediation_action_type="ec2_enforce_imdsv2",
        standards_mappings=[_std("CIS", "AWS-5.6"), _std("NIST_800_53", "SC-7"), _std("SOC2", "CC6.6")],
        evaluator=_eval_imdsv1,
        exploitability=0.85, privilege_impact=0.85,
        rego_package="cloudsentinel.compute",
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-CMP-004",
        name="Compute Instance Missing Detailed Security Monitoring",
        description="Virtual machine lacks detailed telemetry/monitoring enabled.",
        provider="multi",
        affected_resource_types=["vm"],
        risk_category="compute",
        severity="low",
        remediation_instructions="Enable detailed monitoring and host security/EDR telemetry agents.",
        remediation_action_type=None,
        standards_mappings=[_std("NIST_CSF", "DE.CM-1"), _std("SOC2", "CC7.1")],
        evaluator=_eval_vm_monitoring,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-CMP-005",
        name="Unsupported / Deprecated Serverless Runtime",
        description="Serverless function executes on an end-of-life runtime lacking security patches.",
        provider="multi",
        affected_resource_types=["serverless_function"],
        risk_category="compute",
        severity="medium",
        remediation_instructions="Upgrade serverless runtime to a currently supported LTS version.",
        remediation_action_type=None,
        standards_mappings=[_std("NIST_800_53", "SI-2"), _std("ISO_27001", "A.8.8")],
        evaluator=_eval_deprecated_runtime,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-CMP-006",
        name="Publicly Exposed Kubernetes Control Plane Endpoint",
        description="Kubernetes API server endpoint is publicly reachable from 0.0.0.0/0.",
        provider="multi",
        affected_resource_types=["kubernetes_cluster"],
        risk_category="compute",
        severity="critical",
        remediation_instructions="Disable public Kubernetes API access or restrict publicAccessCidrs to corporate bastions.",
        remediation_action_type=None,
        standards_mappings=[_std("CIS", "EKS-5.4.1"), _std("NIST_800_53", "SC-7")],
        evaluator=_eval_k8s_public_endpoint,
        exploitability=0.9, exposure_level=1.0, privilege_impact=0.9,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-DB-001",
        name="Publicly Accessible Database Endpoint",
        description="Managed database instance is configured with public network accessibility.",
        provider="multi",
        affected_resource_types=["database"],
        risk_category="database",
        severity="critical",
        remediation_instructions="Set PubliclyAccessible=false and place database inside private VPC subnets.",
        remediation_action_type=None,
        standards_mappings=[
            _std("CIS", "AWS-2.3.2"), _std("NIST_CSF", "PR.DS-1"), _std("PCI_DSS", "1.3"), _std("GDPR", "Art.32")
        ],
        evaluator=_eval_db_public,
        exploitability=0.9, exposure_level=1.0, data_sensitivity=0.95, business_impact=0.95,
        rego_package="cloudsentinel.database",
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-DB-002",
        name="Database Missing Encryption at Rest",
        description="Managed database storage encryption is disabled.",
        provider="multi",
        affected_resource_types=["database"],
        risk_category="database",
        severity="high",
        remediation_instructions="Enable storage encryption using KMS customer-managed keys.",
        remediation_action_type=None,
        standards_mappings=[
            _std("CIS", "AWS-2.3.1"), _std("NIST_800_53", "SC-28"), _std("PCI_DSS", "3.5"), _std("GDPR", "Art.32")
        ],
        evaluator=_eval_db_unencrypted,
        data_sensitivity=0.95,
        rego_package="cloudsentinel.database",
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-DB-003",
        name="Database Weak Authentication / Transport Configuration",
        description="Database disables IAM/AD authentication or does not enforce TLS connections.",
        provider="multi",
        affected_resource_types=["database"],
        risk_category="database",
        severity="medium",
        remediation_instructions="Enable IAM/Entra database authentication and enforce SSL/TLS connections.",
        remediation_action_type=None,
        standards_mappings=[_std("CIS", "AWS-2.3.3"), _std("NIST_800_53", "IA-2"), _std("PCI_DSS", "4.2")],
        evaluator=_eval_db_weak_auth,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-DB-004",
        name="Database Missing Automated Backups or Short Retention",
        description="Database backup retention period is below the minimum 7-day threshold.",
        provider="multi",
        affected_resource_types=["database"],
        risk_category="database",
        severity="medium",
        remediation_instructions="Configure automated daily database backups with >= 7 days retention.",
        remediation_action_type=None,
        standards_mappings=[_std("NIST_CSF", "PR.IP-4"), _std("ISO_27001", "A.8.13"), _std("SOC2", "A1.2")],
        evaluator=_eval_db_backups,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-LOG-001",
        name="Cloud Audit Logging Disabled",
        description="Control-plane audit logging (CloudTrail / Activity Log / Cloud Audit) is disabled.",
        provider="multi",
        affected_resource_types=["audit_logging"],
        risk_category="logging",
        severity="critical",
        remediation_instructions="Enable multi-region cloud audit logging immediately and route logs to protected storage.",
        remediation_action_type=None,
        standards_mappings=[
            _std("CIS", "AWS-3.1"), _std("NIST_CSF", "DE.CM-7"), _std("NIST_800_53", "AU-2"),
            _std("ISO_27001", "A.8.15"), _std("SOC2", "CC7.2"), _std("PCI_DSS", "10.1"),
        ],
        evaluator=_eval_audit_logging_disabled,
        exploitability=0.6, privilege_impact=0.8, business_impact=0.9,
        rego_package="cloudsentinel.logging",
    ),
    BuiltinRuleSpec(
        rule_code="CS-AWS-LOG-002",
        name="CloudTrail Not Multi-Region or Log Validation Disabled",
        description="CloudTrail trail lacks multi-region coverage or log file integrity validation.",
        provider="aws",
        affected_resource_types=["audit_logging"],
        risk_category="logging",
        severity="high",
        remediation_instructions="Enable IsMultiRegionTrail and LogFileValidationEnabled on CloudTrail.",
        remediation_action_type=None,
        standards_mappings=[_std("CIS", "AWS-3.2"), _std("NIST_800_53", "AU-9"), _std("PCI_DSS", "10.5")],
        evaluator=_eval_cloudtrail_integrity,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-LOG-003",
        name="Insufficient Security Log Retention Period",
        description="Audit or security log retention is configured for fewer than 90 days.",
        provider="multi",
        affected_resource_types=["audit_logging"],
        risk_category="logging",
        severity="medium",
        remediation_instructions="Increase audit log retention to at least 365 days.",
        remediation_action_type=None,
        standards_mappings=[_std("NIST_800_53", "AU-11"), _std("PCI_DSS", "10.7"), _std("SOC2", "CC7.2")],
        evaluator=_eval_log_retention,
    ),
    BuiltinRuleSpec(
        rule_code="CS-MULTI-LOG-004",
        name="KMS Encryption Key Rotation Disabled",
        description="Customer-managed encryption key does not have automatic annual rotation enabled.",
        provider="multi",
        affected_resource_types=["encryption_key"],
        risk_category="logging",
        severity="medium",
        remediation_instructions="Enable automatic annual key rotation on customer-managed KMS keys.",
        remediation_action_type=None,
        standards_mappings=[_std("CIS", "AWS-3.8"), _std("NIST_800_53", "SC-12"), _std("PCI_DSS", "3.6")],
        evaluator=_eval_kms_rotation,
        rego_package="cloudsentinel.logging",
    ),
]

BUILTIN_RULES_BY_CODE: dict[str, BuiltinRuleSpec] = {r.rule_code: r for r in BUILTIN_RULES}
