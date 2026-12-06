"""Stateful Sandbox / Demo Cloud Target adapter for realistic CSPM & Threat Demos."""

from __future__ import annotations

import copy
import json
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

from app.adapters.cloud.base import (
    CloudCredentialValidationError,
    CloudProviderAdapter,
    ConnectionValidationResult,
    DiscoveredAsset,
    DiscoveredRelationship,
    NormalizedCloudEvent,
    NormalizedProviderFinding,
    RemediationExecutionResult,
    RemediationPlan,
)
from app.core.config import get_settings
from app.db.base import utcnow

_DEFAULT_ASSETS: list[dict[str, Any]] = [
    {
        "external_id": "demo:s3:::demo-customer-exports-bucket",
        "name": "demo-customer-exports-bucket",
        "region": "us-east-1",
        "resource_type": "storage_bucket",
        "is_public": True,
        "criticality": "critical",
        "ownership_metadata": {"owner": "data-platform@cloudsentinel.io", "environment": "demo-sandbox"},
        "configuration": {
            "bucket_name": "demo-customer-exports-bucket",
            "public_access_block": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
            "acl_public": True,
            "encryption_enabled": False,
            "logging_enabled": False,
            "versioning_status": "Disabled",
        },
    },
    {
        "external_id": "demo:iam::000000000000:role/DemoAdminWildcardRole",
        "name": "demo-admin-wildcard-role",
        "region": "global",
        "resource_type": "iam_role",
        "is_public": True,
        "criticality": "critical",
        "ownership_metadata": {"owner": "platform-iam@cloudsentinel.io", "environment": "demo-sandbox"},
        "configuration": {
            "role_name": "DemoAdminWildcardRole",
            "has_admin_policy": True,
            "attached_policies": ["AdministratorAccess"],
            "inline_policies": [
                {
                    "Statement": [
                        {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}
                    ]
                }
            ],
            "trust_policy": {
                "Statement": [
                    {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}
                ]
            },
        },
    },
    {
        "external_id": "demo:iam::000000000000:user/demo-ops-user",
        "name": "demo-ops-user",
        "region": "global",
        "resource_type": "iam_user",
        "is_public": False,
        "criticality": "high",
        "ownership_metadata": {"owner": "secops@cloudsentinel.io", "environment": "demo-sandbox"},
        "configuration": {
            "user_name": "demo-ops-user",
            "has_console_access": True,
            "mfa_enabled": False,
            "has_admin_policy": True,
            "attached_policies": ["AdministratorAccess"],
            "access_keys": [
                {
                    "access_key_id": "AKIADEMOEXAMPLEKEY01",
                    "status": "Active",
                    "last_used_date": "2025-01-10T00:00:00Z",
                }
            ],
        },
    },
    {
        "external_id": "demo:ec2:us-east-1:000000000000:security-group/sg-demo-open",
        "name": "demo-open-ssh-db-sg",
        "region": "us-east-1",
        "resource_type": "security_group",
        "is_public": True,
        "criticality": "high",
        "ownership_metadata": {"owner": "netsec@cloudsentinel.io", "environment": "demo-sandbox"},
        "configuration": {
            "group_id": "sg-demo-open",
            "ingress_rules": [
                {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["0.0.0.0/0"]},
                {"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidrs": ["0.0.0.0/0"]},
            ],
        },
    },
    {
        "external_id": "demo:ec2:us-east-1:000000000000:instance/i-demo-web01",
        "name": "demo-web-prod-01",
        "region": "us-east-1",
        "resource_type": "vm",
        "is_public": True,
        "criticality": "high",
        "ownership_metadata": {"owner": "app-team@cloudsentinel.io", "environment": "demo-sandbox"},
        "configuration": {
            "instance_id": "i-demo-web01",
            "public_ip": "198.51.100.42",
            "http_endpoint": "enabled",
            "imdsv2_required": False,
            "monitoring_enabled": False,
            "iam_instance_profile": "DemoAdminWildcardRole",
        },
    },
    {
        "external_id": "demo:rds:us-west-2:000000000000:db:demo-orders-db",
        "name": "demo-orders-postgres",
        "region": "us-west-2",
        "resource_type": "database",
        "is_public": True,
        "criticality": "critical",
        "ownership_metadata": {"owner": "dba@cloudsentinel.io", "environment": "demo-sandbox"},
        "configuration": {
            "db_instance": "demo-orders-postgres",
            "publicly_accessible": True,
            "storage_encrypted": False,
            "iam_database_authentication_enabled": False,
            "ssl_enforced": False,
            "backup_retention_period": 1,
        },
    },
    {
        "external_id": "demo:cloudtrail:us-east-1:000000000000:trail/demo-main-trail",
        "name": "demo-cloudtrail-main",
        "region": "us-east-1",
        "resource_type": "audit_logging",
        "is_public": False,
        "criticality": "high",
        "ownership_metadata": {"owner": "secops@cloudsentinel.io", "environment": "demo-sandbox"},
        "configuration": {
            "trail_name": "demo-main-trail",
            "logging_enabled": False,
            "trail_count": 1,
            "multi_region": False,
            "log_file_validation_enabled": False,
            "retention_days": 14,
        },
    },
    {
        "external_id": "demo:kms:us-east-1:000000000000:key/demo-hardened-cmk",
        "name": "demo-hardened-kms-key",
        "region": "us-east-1",
        "resource_type": "encryption_key",
        "is_public": False,
        "criticality": "medium",
        "ownership_metadata": {"owner": "crypto@cloudsentinel.io", "environment": "demo-sandbox"},
        "configuration": {
            "key_id": "demo-hardened-cmk",
            "rotation_enabled": True,
            "state": "Enabled",
        },
    },
]

_DEFAULT_RELATIONSHIPS: list[dict[str, str]] = [
    {
        "source_external_id": "demo:ec2:us-east-1:000000000000:instance/i-demo-web01",
        "target_external_id": "demo:ec2:us-east-1:000000000000:security-group/sg-demo-open",
        "relationship_type": "PROTECTED_BY",
    },
    {
        "source_external_id": "demo:ec2:us-east-1:000000000000:instance/i-demo-web01",
        "target_external_id": "demo:iam::000000000000:role/DemoAdminWildcardRole",
        "relationship_type": "USES_ROLE",
    },
    {
        "source_external_id": "demo:ec2:us-east-1:000000000000:instance/i-demo-web01",
        "target_external_id": "demo:s3:::demo-customer-exports-bucket",
        "relationship_type": "ACCESSES",
    },
    {
        "source_external_id": "demo:ec2:us-east-1:000000000000:instance/i-demo-web01",
        "target_external_id": "demo:rds:us-west-2:000000000000:db:demo-orders-db",
        "relationship_type": "CONNECTS_TO",
    },
]


class DemoCloudAdapter(CloudProviderAdapter):
    """Realistic stateful sandbox target simulating cloud posture, threats, and remediations."""

    provider_name = "demo"

    @staticmethod
    def _state_file(account_identifier: str) -> Path:
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", account_identifier).strip("._") or "default"
        db_dir = Path(get_settings().sqlite_database_path).expanduser().resolve().parent
        target_dir = db_dir / "demo_targets"
        target_dir.mkdir(parents=True, exist_ok=True)
        return target_dir / f"{safe_id}.json"

    @classmethod
    def reset_state(cls, account_identifier: str) -> None:
        path = cls._state_file(account_identifier)
        if path.exists():
            path.unlink()

    @classmethod
    def _load_or_init_state(cls, account_identifier: str) -> dict[str, Any]:
        path = cls._state_file(account_identifier)
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                pass
        state = {
            "assets": copy.deepcopy(_DEFAULT_ASSETS),
            "relationships": copy.deepcopy(_DEFAULT_RELATIONSHIPS),
        }
        cls._save_state(account_identifier, state)
        return state

    @classmethod
    def _save_state(cls, account_identifier: str, state: dict[str, Any]) -> None:
        path = cls._state_file(account_identifier)
        path.write_text(json.dumps(state, indent=2), encoding="utf-8")

    def validate_credential_policy(self, credentials: dict[str, Any]) -> None:
        raw_dump = json.dumps(credentials).lower()
        if credentials.get("is_root") is True or ":root" in raw_dump:
            raise CloudCredentialValidationError(
                "Root credentials or ':root' identities are strictly prohibited even in Demo mode."
            )
        auth_mode = credentials.get("auth_mode", "demo_sandbox")
        if auth_mode != "demo_sandbox":
            raise CloudCredentialValidationError(
                f"Unsupported Demo Sandbox auth_mode '{auth_mode}'; use 'demo_sandbox'."
            )

    async def validate_connection(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> ConnectionValidationResult:
        try:
            self.validate_credential_policy(credentials)
        except CloudCredentialValidationError as exc:
            return ConnectionValidationResult(
                valid=False,
                provider="demo",
                account_identifier=account_identifier,
                status="invalid_credentials",
                message=str(exc),
                is_root_or_disallowed=True,
            )

        if credentials.get("simulate_failure"):
            return ConnectionValidationResult(
                valid=False,
                provider="demo",
                account_identifier=account_identifier,
                status="invalid_credentials",
                message="Simulated demo credential validation failure requested.",
            )

        return ConnectionValidationResult(
            valid=True,
            provider="demo",
            account_identifier=account_identifier,
            status="connected",
            message="Demo Sandbox Cloud Target validated (simulated multi-resource lab environment).",
            granted_permissions=[
                "demo:storage:ListBuckets",
                "demo:iam:ListRoles",
                "demo:network:DescribeSecurityGroups",
                "demo:compute:DescribeInstances",
                "demo:database:DescribeInstances",
                "demo:logging:ReadAuditEvents",
            ],
            identity_arn_or_id=f"demo-scanner@{account_identifier}",
        )

    async def discover_resources(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> tuple[list[DiscoveredAsset], list[DiscoveredRelationship]]:
        if credentials.get("reset_demo_state"):
            self.reset_state(account_identifier)
        state = self._load_or_init_state(account_identifier)

        assets = [
            DiscoveredAsset(
                external_id=item["external_id"],
                name=item["name"],
                provider="demo",
                region=item["region"],
                resource_type=item["resource_type"],
                is_public=bool(item.get("is_public", False)),
                criticality=item.get("criticality", "medium"),
                ownership_metadata=dict(item.get("ownership_metadata", {})),
                configuration=copy.deepcopy(item["configuration"]),
            )
            for item in state["assets"]
        ]
        relationships = [
            DiscoveredRelationship(
                source_external_id=rel["source_external_id"],
                target_external_id=rel["target_external_id"],
                relationship_type=rel["relationship_type"],
            )
            for rel in state["relationships"]
        ]
        return assets, relationships

    async def collect_events(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        since=None,
        regions: list[str] | None = None,
    ) -> list[NormalizedCloudEvent]:
        base_time = utcnow() - timedelta(minutes=8)
        prefix = re.sub(r"[^A-Za-z0-9_-]", "", account_identifier)[:12] or "demo"
        return [
            NormalizedCloudEvent(
                event_dedup_key=f"{prefix}-chain-1",
                provider="demo",
                region="us-east-1",
                event_time=base_time,
                event_type="DemoConsoleSignIn",
                action="ConsoleLogin",
                actor_id="demo-intruder-session",
                source_ip="198.51.100.77",
                geo_country="RU",
                geo_city="Unknown",
                raw_metadata={"mfa_used": False, "demo_target": account_identifier},
            ),
            NormalizedCloudEvent(
                event_dedup_key=f"{prefix}-chain-2",
                provider="demo",
                region="us-east-1",
                event_time=base_time + timedelta(minutes=2),
                event_type="DemoApiCall",
                action="AssumeRole",
                actor_id="demo-intruder-session",
                resource_external_id="demo:iam::000000000000:role/DemoAdminWildcardRole",
                source_ip="198.51.100.77",
                geo_country="RU",
            ),
            NormalizedCloudEvent(
                event_dedup_key=f"{prefix}-chain-3",
                provider="demo",
                region="us-east-1",
                event_time=base_time + timedelta(minutes=3),
                event_type="DemoApiCall",
                action="PutUserPolicy",
                actor_id="demo-intruder-session",
                resource_external_id="demo:iam::000000000000:user/demo-ops-user",
                source_ip="198.51.100.77",
                geo_country="RU",
            ),
            NormalizedCloudEvent(
                event_dedup_key=f"{prefix}-chain-4",
                provider="demo",
                region="us-east-1",
                event_time=base_time + timedelta(minutes=4),
                event_type="DemoApiCall",
                action="StopLogging",
                actor_id="demo-intruder-session",
                resource_external_id="demo:cloudtrail:us-east-1:000000000000:trail/demo-main-trail",
                source_ip="198.51.100.77",
                geo_country="RU",
            ),
            NormalizedCloudEvent(
                event_dedup_key=f"{prefix}-chain-5",
                provider="demo",
                region="us-east-1",
                event_time=base_time + timedelta(minutes=5),
                event_type="DemoDataAccess",
                action="GetObject",
                actor_id="demo-intruder-session",
                resource_external_id="demo:s3:::demo-customer-exports-bucket",
                source_ip="198.51.100.77",
                geo_country="RU",
                bytes_transferred=850_000_000,
            ),
        ]

    async def collect_provider_findings(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> list[NormalizedProviderFinding]:
        return [
            NormalizedProviderFinding(
                external_finding_id=f"demo-gd-{account_identifier}-001",
                source="demo_threat_detector",
                provider="demo",
                region="us-east-1",
                resource_external_id="demo:iam::000000000000:user/demo-ops-user",
                title="UnauthorizedAccess: Demo IAM Credentials Used From Known Bad IP 198.51.100.77",
                description=(
                    "Simulated detector observed console sign-in without MFA followed by "
                    "wildcard privilege policy modification and bulk bucket export."
                ),
                severity="critical",
                risk_category="iam",
                evidence={"source_ip": "198.51.100.77", "actor": "demo-intruder-session"},
                remediation_instructions="Revoke compromised demo access keys and enforce MFA.",
                observed_at=utcnow(),
            ),
        ]

    async def preview_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        resource_config: dict[str, Any],
        parameters: dict[str, Any] | None = None,
    ) -> RemediationPlan:
        if action_type == "s3_block_public_access":
            return RemediationPlan(
                action_type=action_type,
                title=f"Enable Public Access Block on Demo Bucket {resource_external_id}",
                description="Enable all four Block Public Access controls and remove public ACL flag in demo sandbox.",
                impact_level="high",
                before_state={
                    "public_access_block": resource_config.get("public_access_block", {}),
                    "acl_public": resource_config.get("acl_public", True),
                    "is_public": True,
                },
                proposed_after_state={
                    "public_access_block": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                    "acl_public": False,
                    "is_public": False,
                },
            )
        if action_type == "s3_enable_encryption":
            return RemediationPlan(
                action_type=action_type,
                title=f"Enable Default AES-256 Encryption on {resource_external_id}",
                description="Enforce default server-side encryption on the demo storage bucket.",
                impact_level="medium",
                before_state={"encryption_enabled": resource_config.get("encryption_enabled", False)},
                proposed_after_state={"encryption_enabled": True},
            )
        if action_type == "ec2_enforce_imdsv2":
            return RemediationPlan(
                action_type=action_type,
                title=f"Enforce IMDSv2 on Demo Instance {resource_external_id}",
                description="Require session-oriented HttpTokens=required on demo compute metadata service.",
                impact_level="medium",
                before_state={"imdsv2_required": resource_config.get("imdsv2_required", False)},
                proposed_after_state={"imdsv2_required": True},
            )
        if action_type == "sg_restrict_ingress":
            return RemediationPlan(
                action_type=action_type,
                title=f"Restrict Public Internet Ingress on {resource_external_id}",
                description="Replace 0.0.0.0/0 SSH/database ingress rules with private corporate CIDR 10.0.0.0/8.",
                impact_level="high",
                before_state={"ingress_rules": resource_config.get("ingress_rules", []), "is_public": True},
                proposed_after_state={
                    "ingress_rules": [
                        {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["10.0.0.0/8"]}
                    ],
                    "is_public": False,
                },
            )
        if action_type == "iam_revoke_access_key":
            return RemediationPlan(
                action_type=action_type,
                title=f"Deactivate Exposed Demo IAM Access Keys on {resource_external_id}",
                description="Mark stale/exposed IAM access keys Inactive in the demo sandbox target.",
                impact_level="high",
                before_state={"access_keys": resource_config.get("access_keys", [])},
                proposed_after_state={
                    "access_keys": [
                        {**k, "status": "Inactive"} for k in resource_config.get("access_keys", [])
                    ]
                },
            )
        raise ValueError(f"Unsupported Demo remediation action_type: {action_type}")

    async def execute_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        proposed_after_state: dict[str, Any],
        parameters: dict[str, Any] | None = None,
    ) -> RemediationExecutionResult:
        state = self._load_or_init_state(account_identifier)
        target = next((a for a in state["assets"] if a["external_id"] == resource_external_id), None)
        if target is None:
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"Demo resource {resource_external_id} not found in sandbox state.",
            )

        cfg = target["configuration"]
        if action_type == "s3_block_public_access":
            cfg["public_access_block"] = copy.deepcopy(proposed_after_state["public_access_block"])
            cfg["acl_public"] = False
            target["is_public"] = False
        elif action_type == "s3_enable_encryption":
            cfg["encryption_enabled"] = True
        elif action_type == "ec2_enforce_imdsv2":
            cfg["imdsv2_required"] = True
        elif action_type == "sg_restrict_ingress":
            cfg["ingress_rules"] = copy.deepcopy(proposed_after_state["ingress_rules"])
            target["is_public"] = False
        elif action_type == "iam_revoke_access_key":
            cfg["access_keys"] = copy.deepcopy(proposed_after_state["access_keys"])
        else:
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"Unsupported Demo remediation action_type: {action_type}",
            )

        self._save_state(account_identifier, state)
        return RemediationExecutionResult(
            success=True,
            confirmed_by_provider=True,
            message=f"Demo target '{resource_external_id}' remediated ({action_type}). Re-scan to verify finding resolution.",
            after_state=copy.deepcopy(cfg),
            provider_confirmation={"sandbox_verified": True, "resource": resource_external_id},
        )

    async def rollback_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        before_state: dict[str, Any],
    ) -> RemediationExecutionResult:
        state = self._load_or_init_state(account_identifier)
        target = next((a for a in state["assets"] if a["external_id"] == resource_external_id), None)
        if target is None:
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"Demo resource {resource_external_id} not found.",
            )

        cfg = target["configuration"]
        for key, val in before_state.items():
            if key == "is_public":
                target["is_public"] = bool(val)
            else:
                cfg[key] = copy.deepcopy(val)
        self._save_state(account_identifier, state)
        return RemediationExecutionResult(
            success=True,
            confirmed_by_provider=True,
            message=f"Rolled back Demo target '{resource_external_id}' ({action_type}) to pre-change state.",
            after_state=copy.deepcopy(cfg),
        )
