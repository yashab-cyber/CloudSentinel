"""Microsoft Azure cloud integration adapter (Managed Identity & Service Principal)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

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

_AZURE_ALLOWED_DOMAINS = {
    "login.microsoftonline.com",
    "management.azure.com",
    "graph.microsoft.com",
}


class AzureCloudAdapter(CloudProviderAdapter):
    """Azure Resource Manager, Entra ID, Storage, Monitor, Key Vault, and Defender adapter."""

    provider_name = "azure"

    def validate_credential_policy(self, credentials: dict[str, Any]) -> None:
        if credentials.get("is_root") or credentials.get("global_admin_password"):
            raise CloudCredentialValidationError(
                "Root or user-password credentials are prohibited for Azure integrations."
            )
        auth_mode = credentials.get("auth_mode", "service_principal")
        if auth_mode == "service_principal":
            for req in ("tenant_id", "client_id", "client_secret"):
                if not credentials.get(req):
                    raise CloudCredentialValidationError(
                        f"Azure service principal requires '{req}'."
                    )
        elif auth_mode == "managed_identity":
            if not credentials.get("subscription_id"):
                raise CloudCredentialValidationError(
                    "Azure managed identity requires 'subscription_id'."
                )
        else:
            raise CloudCredentialValidationError(f"Unsupported Azure auth_mode: {auth_mode}")

    async def _acquire_token(
        self, credentials: dict[str, Any], scope: str = "https://management.azure.com/.default"
    ) -> str:
        self.validate_credential_policy(credentials)
        auth_mode = credentials.get("auth_mode", "service_principal")
        if auth_mode == "managed_identity":
            # Managed Identity IMDS endpoint is used strictly for the runtime host's own token
            params = {
                "api-version": "2018-02-01",
                "resource": scope.removesuffix("/.default"),
            }
            if credentials.get("client_id"):
                params["client_id"] = credentials["client_id"]
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(
                    "http://169.254.169.254/metadata/identity/oauth2/token",
                    params=params,
                    headers={"Metadata": "true"},
                )
                resp.raise_for_status()
                return resp.json()["access_token"]

        tenant_id = credentials["tenant_id"]
        token_url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
        resp = await safe_http_request(
            "POST",
            token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": credentials["client_id"],
                "client_secret": credentials["client_secret"],
                "scope": scope,
            },
            allow_http=False,
            allowed_domains=_AZURE_ALLOWED_DOMAINS,
            allow_private=False,
            timeout=10.0,
        )
        resp.raise_for_status()
        return resp.json()["access_token"]

    async def _arm_get(self, token: str, path: str, api_version: str) -> dict[str, Any]:
        url = f"https://management.azure.com{path}"
        resp = await safe_http_request(
            "GET",
            url,
            headers={"Authorization": f"Bearer {token}"},
            params={"api-version": api_version},
            allow_http=False,
            allowed_domains=_AZURE_ALLOWED_DOMAINS,
            allow_private=False,
            timeout=15.0,
        )
        resp.raise_for_status()
        return resp.json()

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
                provider="azure",
                account_identifier=account_identifier,
                status="invalid_credentials",
                message=str(exc),
                is_root_or_disallowed=True,
            )

        try:
            token = await self._acquire_token(credentials)
            sub_data = await self._arm_get(
                token, f"/subscriptions/{account_identifier}", "2022-12-01"
            )
            granted = ["Microsoft.Resources/subscriptions/read"]
            missing: list[str] = []
            try:
                await self._arm_get(
                    token, f"/subscriptions/{account_identifier}/resources", "2021-04-01"
                )
                granted.append("Microsoft.Resources/subscriptions/resourceGroups/resources/read")
            except httpx.HTTPError:
                missing.append("Microsoft.Resources/subscriptions/resourceGroups/resources/read")

            return ConnectionValidationResult(
                valid=len(missing) == 0,
                provider="azure",
                account_identifier=sub_data.get("subscriptionId", account_identifier),
                status="connected" if not missing else "insufficient_permissions",
                message=(
                    "Azure subscription connectivity and Reader permissions verified."
                    if not missing
                    else "Missing Reader permissions on Azure subscription."
                ),
                granted_permissions=granted,
                missing_permissions=missing,
                identity_arn_or_id=credentials.get("client_id") or "managed-identity",
            )
        except httpx.HTTPError as exc:
            return ConnectionValidationResult(
                valid=False,
                provider="azure",
                account_identifier=account_identifier,
                status="unreachable",
                message=f"Azure connection failed: {exc}",
            )

    @staticmethod
    def _map_arm_resource(item: dict[str, Any]) -> DiscoveredAsset:
        rtype = str(item.get("type", "")).lower()
        props = item.get("properties", {}) or {}
        loc = item.get("location", "global")
        mapped_type = "cloud_resource"
        is_public = False
        config: dict[str, Any] = dict(props)

        if rtype == "microsoft.storage/storageaccounts":
            mapped_type = "storage_bucket"
            is_public = bool(props.get("allowBlobPublicAccess", True))
            config["encryption_enabled"] = bool(
                props.get("encryption", {}).get("services", {}).get("blob", {}).get("enabled", True)
            )
            config["https_only"] = bool(props.get("supportsHttpsTrafficOnly", False))
        elif rtype == "microsoft.compute/virtualmachines":
            mapped_type = "vm"
        elif rtype == "microsoft.network/networksecuritygroups":
            mapped_type = "security_group"
            rules = props.get("securityRules", [])
            is_public = any(
                r.get("properties", {}).get("direction") == "Inbound"
                and r.get("properties", {}).get("access") == "Allow"
                and r.get("properties", {}).get("sourceAddressPrefix") in ("*", "0.0.0.0/0", "Internet")
                for r in rules
            )
        elif rtype == "microsoft.network/virtualnetworks":
            mapped_type = "virtual_network"
        elif rtype == "microsoft.network/networkinterfaces":
            mapped_type = "network_interface"
        elif rtype == "microsoft.network/publicipaddresses":
            mapped_type = "public_ip"
            is_public = True
        elif rtype == "microsoft.keyvault/vaults":
            mapped_type = "encryption_key"
            config["soft_delete_enabled"] = bool(props.get("enableSoftDelete", False))
            config["purge_protection"] = bool(props.get("enablePurgeProtection", False))
        elif rtype in ("microsoft.sql/servers/databases", "microsoft.dbforpostgresql/servers"):
            mapped_type = "database"
            is_public = props.get("publicNetworkAccess", "Enabled") == "Enabled"
        elif rtype == "microsoft.containerservice/managedclusters":
            mapped_type = "kubernetes_cluster"
        elif rtype == "microsoft.web/sites":
            mapped_type = "serverless_function"
        elif rtype == "microsoft.network/loadbalancers":
            mapped_type = "load_balancer"

        return DiscoveredAsset(
            external_id=item["id"],
            name=item.get("name", item["id"]),
            provider="azure",
            region=loc,
            resource_type=mapped_type,
            is_public=is_public,
            configuration=config,
            ownership_metadata={"tags": item.get("tags", {})},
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

        data = await self._arm_get(
            token, f"/subscriptions/{account_identifier}/resources", "2021-04-01"
        )
        for item in data.get("value", []):
            asset = self._map_arm_resource(item)
            if regions and asset.region not in regions and asset.region != "global":
                continue
            assets.append(asset)

        # Entra ID service principals (optional Graph permission)
        try:
            graph_token = await self._acquire_token(
                credentials, scope="https://graph.microsoft.com/.default"
            )
            resp = await safe_http_request(
                "GET",
                "https://graph.microsoft.com/v1.0/servicePrincipals?$top=100",
                headers={"Authorization": f"Bearer {graph_token}"},
                allow_http=False,
                allowed_domains=_AZURE_ALLOWED_DOMAINS,
                allow_private=False,
            )
            if resp.status_code == 200:
                for sp in resp.json().get("value", []):
                    assets.append(
                        DiscoveredAsset(
                            external_id=f"entra://servicePrincipal/{sp['id']}",
                            name=sp.get("displayName", sp["id"]),
                            provider="azure",
                            region="global",
                            resource_type="service_account",
                            configuration={
                                "app_id": sp.get("appId"),
                                "account_enabled": sp.get("accountEnabled", True),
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
        url = f"https://management.azure.com/subscriptions/{account_identifier}/providers/Microsoft.Insights/eventtypes/management/values"
        resp = await safe_http_request(
            "GET",
            url,
            headers={"Authorization": f"Bearer {token}"},
            params={
                "api-version": "2015-04-01",
                "$filter": f"eventTimestamp ge '{start_time}'",
            },
            allow_http=False,
            allowed_domains=_AZURE_ALLOWED_DOMAINS,
            allow_private=False,
            timeout=15.0,
        )
        if resp.status_code != 200:
            return []
        events: list[NormalizedCloudEvent] = []
        for ev in resp.json().get("value", []):
            ev_time = datetime.fromisoformat(ev["eventTimestamp"].replace("Z", "+00:00"))
            events.append(
                NormalizedCloudEvent(
                    event_dedup_key=ev.get("eventDataId") or ev.get("correlationId"),
                    provider="azure",
                    region=ev.get("resourceGroupName") or "global",
                    event_time=ev_time,
                    event_type="AzureActivityLog",
                    action=ev.get("operationName", {}).get("value", "unknown"),
                    actor_id=ev.get("caller") or "unknown",
                    resource_external_id=ev.get("resourceId"),
                    resource_type=ev.get("resourceType", {}).get("value"),
                    source_ip=ev.get("httpRequest", {}).get("clientIpAddress"),
                    status=ev.get("status", {}).get("value", "Succeeded").lower(),
                    raw_metadata={"level": ev.get("level"), "category": ev.get("category")},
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
        items: list[NormalizedProviderFinding] = []
        try:
            data = await self._arm_get(
                token,
                f"/subscriptions/{account_identifier}/providers/Microsoft.Security/alerts",
                "2022-01-01",
            )
            for alert in data.get("value", []):
                props = alert.get("properties", {})
                items.append(
                    NormalizedProviderFinding(
                        external_finding_id=alert["id"],
                        source="defender_for_cloud",
                        provider="azure",
                        region=props.get("processingEndTimeUtc", "global"),
                        resource_external_id=props.get("compromisedEntity"),
                        title=props.get("alertDisplayName", "Defender Alert"),
                        description=props.get("description", ""),
                        severity=str(props.get("severity", "medium")).lower(),
                        risk_category="threat_detection",
                        evidence={"entities": props.get("entities", [])},
                        remediation_instructions="\n".join(props.get("remediationSteps", [])),
                    )
                )
        except httpx.HTTPError:
            pass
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
        if action_type == "azure_storage_disable_public_blob":
            return RemediationPlan(
                action_type=action_type,
                title=f"Disable public blob access on {resource_external_id}",
                description="Set allowBlobPublicAccess=false and supportsHttpsTrafficOnly=true.",
                impact_level="medium",
                before_state={
                    "allowBlobPublicAccess": resource_config.get("allowBlobPublicAccess", True),
                    "https_only": resource_config.get("https_only", False),
                },
                proposed_after_state={
                    "allowBlobPublicAccess": False,
                    "supportsHttpsTrafficOnly": True,
                },
            )
        raise ValueError(f"Unsupported Azure remediation action_type: {action_type}")

    async def execute_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        proposed_after_state: dict[str, Any],
        parameters: dict[str, Any] | None = None,
    ) -> RemediationExecutionResult:
        if action_type != "azure_storage_disable_public_blob":
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"Unsupported Azure remediation action: {action_type}",
            )
        try:
            token = await self._acquire_token(credentials)
            url = f"https://management.azure.com{resource_external_id}"
            resp = await safe_http_request(
                "PATCH",
                url,
                headers={"Authorization": f"Bearer {token}"},
                params={"api-version": "2023-01-01"},
                json_body={"properties": proposed_after_state},
                allow_http=False,
                allowed_domains=_AZURE_ALLOWED_DOMAINS,
                allow_private=False,
            )
            resp.raise_for_status()
            verify = await self._arm_get(token, resource_external_id, "2023-01-01")
            props = verify.get("properties", {})
            ok = props.get("allowBlobPublicAccess") is False
            return RemediationExecutionResult(
                success=ok,
                confirmed_by_provider=ok,
                message="Azure Storage public blob access disabled and verified." if ok else "Verification mismatch.",
                after_state=props,
                provider_confirmation={"id": resource_external_id, "properties": props},
            )
        except httpx.HTTPError as exc:
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"Azure remediation failed: {exc}",
            )

    async def rollback_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        before_state: dict[str, Any],
    ) -> RemediationExecutionResult:
        if action_type != "azure_storage_disable_public_blob":
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"Rollback unsupported for {action_type}",
            )
        try:
            token = await self._acquire_token(credentials)
            resp = await safe_http_request(
                "PATCH",
                f"https://management.azure.com{resource_external_id}",
                headers={"Authorization": f"Bearer {token}"},
                params={"api-version": "2023-01-01"},
                json_body={"properties": {"allowBlobPublicAccess": before_state.get("allowBlobPublicAccess", True)}},
                allow_http=False,
                allowed_domains=_AZURE_ALLOWED_DOMAINS,
                allow_private=False,
            )
            resp.raise_for_status()
            return RemediationExecutionResult(
                success=True,
                confirmed_by_provider=True,
                message="Rolled back Azure Storage properties.",
                after_state=before_state,
            )
        except httpx.HTTPError as exc:
            return RemediationExecutionResult(
                success=False,
                confirmed_by_provider=False,
                message=f"Azure rollback failed: {exc}",
            )
