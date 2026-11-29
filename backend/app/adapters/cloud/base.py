"""Provider-independent cloud integration interface and normalized domain models."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class ConnectionValidationResult:
    valid: bool
    provider: str
    account_identifier: str
    status: str  # connected | invalid_credentials | insufficient_permissions | unreachable
    message: str
    granted_permissions: list[str] = field(default_factory=list)
    missing_permissions: list[str] = field(default_factory=list)
    identity_arn_or_id: str | None = None
    is_root_or_disallowed: bool = False


@dataclass(slots=True)
class DiscoveredAsset:
    external_id: str
    name: str
    provider: str
    region: str
    resource_type: str
    configuration: dict[str, Any]
    is_public: bool = False
    criticality: str = "medium"
    ownership_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class DiscoveredRelationship:
    source_external_id: str
    target_external_id: str
    relationship_type: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class NormalizedCloudEvent:
    event_dedup_key: str
    provider: str
    region: str
    event_time: datetime
    event_type: str
    action: str
    actor_id: str
    actor_type: str = "iam_principal"
    resource_external_id: str | None = None
    resource_type: str | None = None
    source_ip: str | None = None
    user_agent: str | None = None
    geo_country: str | None = None
    geo_city: str | None = None
    geo_lat: float | None = None
    geo_lon: float | None = None
    asn: str | None = None
    status: str = "success"
    bytes_transferred: int = 0
    raw_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class NormalizedProviderFinding:
    external_finding_id: str
    source: str  # guardduty | defender_for_cloud | gcp_scc
    provider: str
    region: str
    resource_external_id: str | None
    title: str
    description: str
    severity: str
    risk_category: str
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation_instructions: str = ""
    standards_mappings: list[dict[str, str]] = field(default_factory=list)
    observed_at: datetime | None = None


@dataclass(slots=True)
class RemediationPlan:
    action_type: str
    title: str
    description: str
    impact_level: str
    before_state: dict[str, Any]
    proposed_after_state: dict[str, Any]
    rollback_supported: bool = True


@dataclass(slots=True)
class RemediationExecutionResult:
    success: bool
    confirmed_by_provider: bool
    message: str
    after_state: dict[str, Any] | None = None
    provider_confirmation: dict[str, Any] | None = None
    partial_failure: bool = False


class CloudCredentialValidationError(ValueError):
    """Raised when cloud credentials violate security policy (e.g. root credentials)."""


class CloudProviderAdapter(ABC):
    """Unified provider-independent interface for AWS, Azure, GCP, and future clouds."""

    provider_name: str

    @abstractmethod
    def validate_credential_policy(self, credentials: dict[str, Any]) -> None:
        """Ensure provided credentials do not violate policy (e.g., no root keys)."""

    @abstractmethod
    async def validate_connection(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> ConnectionValidationResult:
        """Verify connectivity, caller identity, and read-only permissions prior to scanning."""

    @abstractmethod
    async def discover_resources(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> tuple[list[DiscoveredAsset], list[DiscoveredRelationship]]:
        """Discover cloud inventory and asset relationships."""

    @abstractmethod
    async def collect_events(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        since: datetime | None = None,
        regions: list[str] | None = None,
    ) -> list[NormalizedCloudEvent]:
        """Collect and normalize cloud audit/activity logs."""

    @abstractmethod
    async def collect_provider_findings(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> list[NormalizedProviderFinding]:
        """Collect native cloud security findings (GuardDuty, Defender, SCC)."""

    @abstractmethod
    async def preview_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        resource_config: dict[str, Any],
        parameters: dict[str, Any] | None = None,
    ) -> RemediationPlan:
        """Build a transparent before/after remediation diff without modifying cloud state."""

    @abstractmethod
    async def execute_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        proposed_after_state: dict[str, Any],
        parameters: dict[str, Any] | None = None,
    ) -> RemediationExecutionResult:
        """Execute an authorized remediation action and verify provider confirmation."""

    @abstractmethod
    async def rollback_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        before_state: dict[str, Any],
    ) -> RemediationExecutionResult:
        """Attempt rollback using captured pre-change state."""
