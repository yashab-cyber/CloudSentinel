"""Google Cloud Platform (GCP) integration adapter (Workload Identity & Service Account JWT)."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import jwt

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
from app.core.ssrf import safe_http_request

_GCP_ALLOWED_DOMAINS = {
    "oauth2.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
    "compute.googleapis.com",
    "storage.googleapis.com",
    "logging.googleapis.com",
    "cloudkms.googleapis.com",
    "securitycenter.googleapis.com",
    "sqladmin.googleapis.com",
    "container.googleapis.com",
}


class GCPCloudAdapter(CloudProviderAdapter):
    """GCP multi-service discovery, Cloud Audit Logs, SCC, and remediation adapter."""

    provider_name = "gcp"

    def validate_credential_policy(self, credentials: dict[str, Any]) -> None:
        auth_mode = credentials.get("auth_mode", "workload_identity")
        if credentials.get("user_password") or credentials.get("is_root"):
            raise CloudCredentialValidationError(
                "Root or user password credentials are prohibited for GCP."
            )
        if auth_mode == "service_account":
            sa = credentials.get("service_account_info") or credentials
            for key in ("client_email", "private_key", "token_uri"):
                if not sa.get(key):
                    raise CloudCredentialValidationError(
                        f"GCP service account requires '{key}'."
                    )
        elif auth_mode == "workload_identity":
            if not credentials.get("project_id"):
                raise CloudCredentialValidationError(
                    "GCP workload identity requires 'project_id'."
                )
        else:
            raise CloudCredentialValidationError(f"Unsupported GCP auth_mode: {auth_mode}")

    async def _acquire_token(self, credentials: dict[str, Any]) -> str:
        self.validate_credential_policy(credentials)
        auth_mode = credentials.get("auth_mode", "workload_identity")
        if auth_mode == "workload_identity":
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(
                    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
                    headers={"Metadata-Flavor": "Google"},
                )
                resp.raise_for_status()
                return resp.json()["access_token"]

        sa = credentials.get("service_account_info") or credentials
        now = int(time.time())
        assertion = jwt.encode(
            {
                "iss": sa["client_email"],
                "scope": "https://www.googleapis.com/auth/cloud-platform.read-only https://www.googleapis.com/auth/cloud-platform",
                "aud": "https://oauth2.googleapis.com/token",
                "iat": now,
                "exp": now + 3600,
            },
            sa["private_key"],
            algorithm="RS256",
        )
        resp = await safe_http_request(
            "POST",
            "https://oauth2.googleapis.com/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            },
            allow_http=False,
            allowed_domains=_GCP_ALLOWED_DOMAINS,
            allow_private=False,
            timeout=10.0,
        )
        resp.raise_for_status()
        return resp.json()["access_token"]

    async def _gcp_request(
        self,
        method: str,
        token: str,
        url: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        resp = await safe_http_request(
            method,
            url,
            headers={"Authorization": f"Bearer {token}"},
            json_body=json_body,
            params=params,
            allow_http=False,
            allowed_domains=_GCP_ALLOWED_DOMAINS,
            allow_private=False,
            timeout=15.0,
        )
        resp.raise_for_status()
        return resp.json() if resp.content else {}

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
                provider="gcp",
                account_identifier=account_identifier,
                status="invalid_credentials",
                message=str(exc),
                is_root_or_disallowed=True,
            )

        required_perms = [
            "resourcemanager.projects.get",
            "storage.buckets.list",
            "compute.instances.list",
            "compute.firewalls.list",
            "logging.logEntries.list",
        ]
        try:
            token = await self._acquire_token(credentials)
            result = await self._gcp_request(
                "POST",
                token,
                f"https://cloudresourcemanager.googleapis.com/v1/projects/{account_identifier}:testIamPermissions",
                json_body={"permissions": required_perms},
            )
            granted = result.get("permissions", [])
            missing = [p for p in required_perms if p not in granted]
            sa = credentials.get("service_account_info") or credentials
            return ConnectionValidationResult(
                valid=len(missing) == 0,
                provider="gcp",
                account_identifier=account_identifier,
                status="connected" if not missing else "insufficient_permissions",
                message=(
                    "GCP project permissions verified."
                    if not missing
                    else "Missing required GCP read-only IAM permissions."
                ),
                granted_permissions=granted,
                missing_permissions=missing,
                identity_arn_or_id=sa.get("client_email", "workload-identity"),
            )
        except httpx.HTTPError as exc:
            return ConnectionValidationResult(
                valid=False,
                provider="gcp",
                account_identifier=account_identifier,
                status="unreachable",
                message=f"GCP connection failed: {exc}",
            )

    async def discover_resources(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> tuple[list[DiscoveredAsset], list[DiscoveredRelationship]]:
        token = await self._acquire_token(credentials)
        assets: list[DiscoveredAsset] = []
        rels: list[DiscoveredRelationship] = []

        # Cloud Storage Buckets
        try:
            buckets = await self._gcp_request(
                "GET",
                token,
                "https://storage.googleapis.com/storage/v1/b",
                params={"project": account_identifier},
            )
            for b in buckets.get("items", []):
                bname = b["name"]
                iam_policy: dict[str, Any] = {}
                try:
                    iam_policy = await self._gcp_request(
                        "GET", token, f"https://storage.googleapis.com/storage/v1/b/{bname}/iam"
                    )
                except httpx.HTTPError:
                    pass
                public_members = {"allUsers", "allAuthenticatedUsers"}
                is_public = any(
                    public_members.intersection(set(binding.get("members", [])))
                    for binding in iam_policy.get("bindings", [])
                )
                assets.append(
                    DiscoveredAsset(
                        external_id=f"gs://{bname}",
                        name=bname,
                        provider="gcp",
                        region=str(b.get("location", "global")).lower(),
                        resource_type="storage_bucket",
                        is_public=is_public,
                        configuration={
                            "bucket_name": bname,
                            "uniform_bucket_level_access": bool(
                                b.get("iamConfiguration", {})
                                .get("uniformBucketLevelAccess", {})
                                .get("enabled", False)
                            ),
                            "logging_enabled": bool(b.get("logging")),
                            "retention_policy": b.get("retentionPolicy"),
                            "encryption_enabled": True,
                            "kms_key_name": b.get("encryption", {}).get("defaultKmsKeyName"),
                            "iam_bindings": iam_policy.get("bindings", []),
                        },
                        criticality="high",
                    )
                )
        except httpx.HTTPError:
            pass

        # Compute Firewall Rules
        try:
            fws = await self._gcp_request(
                "GET",
                token,
                f"https://compute.googleapis.com/compute/v1/projects/{account_identifier}/global/firewalls",
            )
            for fw in fws.get("items", []):
                src_ranges = fw.get("sourceRanges", [])
                is_public = (
                    fw.get("direction") == "INGRESS"
                    and not fw.get("disabled", False)
                    and any(r in ("0.0.0.0/0", "::/0") for r in src_ranges)
                    and bool(fw.get("allowed"))
                )
                assets.append(
                    DiscoveredAsset(
                        external_id=fw.get("selfLink", fw["name"]),
                        name=fw["name"],
                        provider="gcp",
                        region="global",
                        resource_type="firewall",
                        is_public=is_public,
                        configuration={
                            "direction": fw.get("direction"),
                            "source_ranges": src_ranges,
                            "allowed": fw.get("allowed", []),
                            "disabled": fw.get("disabled", False),
                        },
                        criticality="high" if is_public else "medium",
                    )
                )
        except httpx.HTTPError:
            pass

        # Service Accounts
        try:
            sas = await self._gcp_request(
                "GET",
                token,
                f"https://iam.googleapis.com/v1/projects/{account_identifier}/serviceAccounts",
            )
            for sa in sas.get("accounts", []):
                assets.append(
                    DiscoveredAsset(
                        external_id=sa["name"],
                        name=sa.get("email", sa["name"]),
                        provider="gcp",
                        region="global",
                        resource_type="service_account",
                        configuration={
                            "email": sa.get("email"),
                            "disabled": sa.get("disabled", False),
                        },
                    )
                )
        except httpx.HTTPError:
            pass

        # Compute Instances (aggregated)
        try:
            insts = await self._gcp_request(
                "GET",
                token,
                f"https://compute.googleapis.com/compute/v1/projects/{account_identifier}/aggregated/instances",
            )
            for zone_data in insts.get("items", {}).values():
                for inst in zone_data.get("instances", []):
                    has_nat = any(
                        bool(nic.get("accessConfigs"))
                        for nic in inst.get("networkInterfaces", [])
                    )
                    assets.append(
                        DiscoveredAsset(
                            external_id=inst.get("selfLink", str(inst["id"])),
                            name=inst["name"],
                            provider="gcp",
                            region=str(inst.get("zone", "global")).split("/")[-1],
                            resource_type="vm",
                            is_public=has_nat,
                            configuration={
                                "machine_type": inst.get("machineType"),
                                "status": inst.get("status"),
                                "metadata_items": inst.get("metadata", {}).get("items", []),
                                "service_accounts": inst.get("serviceAccounts", []),
                            },
                        )
                    )
        except httpx.HTTPError:
            pass

        return assets, rels

    async def collect_events(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        since: datetime | None = None,
        regions: list[str] | None = None,
    ) -> list[NormalizedCloudEvent]:
        token = await self._acquire_token(credentials)
        start_time = (since or (datetime.now(timezone.utc) - timedelta(hours=24))).isoformat()
        try:
            data = await self._gcp_request(
                "POST",
                token,
                "https://logging.googleapis.com/v2/entries:list",
                json_body={
                    "resourceNames": [f"projects/{account_identifier}"],
                    "filter": f'logName:"cloudaudit.googleapis.com" AND timestamp >= "{start_time}"',
                    "pageSize": 200,
                },
            )
        except httpx.HTTPError:
            return []

        events: list[NormalizedCloudEvent] = []
        for entry in data.get("entries", []):
            proto = entry.get("protoPayload", {})
            auth_info = proto.get("authenticationInfo", {})
            req_meta = proto.get("requestMetadata", {})
            ev_time = datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00"))
            events.append(
                NormalizedCloudEvent(
                    event_dedup_key=entry.get("insertId", f"{entry['timestamp']}:{proto.get('methodName', '')}"),
                    provider="gcp",
                    region=entry.get("resource", {}).get("labels", {}).get("location", "global"),
                    event_time=ev_time,
                    event_type="GcpCloudAudit",
                    action=proto.get("methodName", "unknown"),
                    actor_id=auth_info.get("principalEmail", "unknown"),
                    resource_external_id=proto.get("resourceName"),
                    resource_type=entry.get("resource", {}).get("type"),
                    source_ip=req_meta.get("callerIp"),
                    user_agent=req_meta.get("callerSuppliedUserAgent"),
                    status="failed" if proto.get("status", {}).get("code", 0) != 0 else "success",
                    raw_metadata={"service_name": proto.get("serviceName")},
                )
            )
        return events

    async def collect_provider_findings(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> list[NormalizedProviderFinding]:
        token = await self._acquire_token(credentials)
        try:
            data = await self._gcp_request(
                "GET",
                token,
                f"https://securitycenter.googleapis.com/v1/projects/{account_identifier}/sources/-/findings",
                params={"filter": 'state="ACTIVE"', "pageSize": 100},
            )
        except httpx.HTTPError:
            return []

        items: list[NormalizedProviderFinding] = []
        for res in data.get("listFindingsResults", []):
            f = res.get("finding", {})
            items.append(
                NormalizedProviderFinding(
                    external_finding_id=f.get("name", ""),
                    source="gcp_scc",
                    provider="gcp",
                    region="global",
                    resource_external_id=f.get("resourceName"),
                    title=f.get("category", "GCP SCC Finding"),
                    description=f.get("description", f.get("category", "")),
                    severity=str(f.get("severity", "medium")).lower(),
                    risk_category="threat_detection",
                    evidence=f.get("sourceProperties", {}),
                    remediation_instructions=f.get("nextSteps", "Review GCP Security Command Center guidance."),
                )
            )
        return items

    async def preview_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        resource_config: dict[str, Any],
        parameters: dict[str, Any] | None = None,
    ) -> RemediationPlan:
        if action_type == "gcs_enforce_uniform_access":
            return RemediationPlan(
                action_type=action_type,
                title=f"Enable Uniform Bucket-Level Access on {resource_external_id}",
                description="Enforce uniform IAM access and remove public bindings.",
                impact_level="medium",
                before_state={
                    "uniform_bucket_level_access": resource_config.get("uniform_bucket_level_access", False)
                },
                proposed_after_state={"uniformBucketLevelAccess": {"enabled": True}},
            )
        raise ValueError(f"Unsupported GCP remediation action_type: {action_type}")

    async def execute_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        proposed_after_state: dict[str, Any],
        parameters: dict[str, Any] | None = None,
    ) -> RemediationExecutionResult:
        if action_type != "gcs_enforce_uniform_access":
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"Unsupported GCP remediation action: {action_type}",
            )
        try:
            token = await self._acquire_token(credentials)
            bucket = resource_external_id.removeprefix("gs://")
            resp = await self._gcp_request(
                "PATCH",
                token,
                f"https://storage.googleapis.com/storage/v1/b/{bucket}",
                json_body={"iamConfiguration": proposed_after_state},
            )
            enabled = bool(
                resp.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {}).get("enabled")
            )
            return RemediationExecutionResult(
                success=enabled,
                confirmed_by_provider=enabled,
                message="GCS Uniform Bucket-Level Access enforced and confirmed." if enabled else "Verification failed.",
                after_state=resp.get("iamConfiguration", {}),
                provider_confirmation={"bucket": bucket, "iamConfiguration": resp.get("iamConfiguration", {})},
            )
        except httpx.HTTPError as exc:
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"GCP remediation failed: {exc}",
            )

    async def rollback_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        before_state: dict[str, Any],
    ) -> RemediationExecutionResult:
        if action_type != "gcs_enforce_uniform_access":
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"Rollback unsupported for {action_type}",
            )
        try:
            token = await self._acquire_token(credentials)
            bucket = resource_external_id.removeprefix("gs://")
            resp = await self._gcp_request(
                "PATCH",
                token,
                f"https://storage.googleapis.com/storage/v1/b/{bucket}",
                json_body={
                    "iamConfiguration": {
                        "uniformBucketLevelAccess": {
                            "enabled": bool(before_state.get("uniform_bucket_level_access", False))
                        }
                    }
                },
            )
            return RemediationExecutionResult(
                success=True,
                confirmed_by_provider=True,
                message="Rolled back GCS uniform bucket-level access.",
                after_state=resp.get("iamConfiguration", {}),
            )
        except httpx.HTTPError as exc:
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"GCP rollback failed: {exc}",
            )
