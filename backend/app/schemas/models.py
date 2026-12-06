"""Typed Pydantic v2 schemas ensuring strict input validation and zero credential leakage."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from email_validator import validate_email
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from app.core.config import get_settings


def _validate_email_address(value: str) -> str:
    cfg = get_settings()
    result = validate_email(
        value,
        check_deliverability=False,
        test_environment=(cfg.app_env in ("test", "development")),
    )
    return result.normalized


ValidatedEmail = Annotated[str, AfterValidator(_validate_email_address)]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- Auth & Organization ---

class RegisterRequest(BaseModel):
    email: ValidatedEmail
    password: str = Field(min_length=10, max_length=128)
    full_name: str = Field(min_length=2, max_length=200)
    organization_name: str = Field(min_length=2, max_length=200)


class LoginRequest(BaseModel):
    email: ValidatedEmail
    password: str = Field(min_length=1, max_length=128)
    organization_id: uuid.UUID | None = None
    mfa_code: str | None = Field(default=None, max_length=20)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=16)


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=10)


class PasswordResetRequest(BaseModel):
    email: ValidatedEmail


class PasswordResetConfirmRequest(BaseModel):
    token: str = Field(min_length=10)
    new_password: str = Field(min_length=10, max_length=128)


class MFAEnableRequest(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class UserSummary(ORMModel):
    id: uuid.UUID
    email: ValidatedEmail
    full_name: str
    email_verified: bool
    mfa_enabled: bool


class OrganizationSummary(ORMModel):
    id: uuid.UUID
    name: str
    slug: str
    plan_tier: str


class AuthTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: UserSummary
    organization: OrganizationSummary
    role: str


class MemberInviteRequest(BaseModel):
    email: ValidatedEmail
    full_name: str = Field(min_length=2, max_length=200)
    password: str = Field(min_length=10, max_length=128)
    role_name: Literal[
        "Organization Owner",
        "Security Administrator",
        "Security Analyst",
        "Auditor",
        "Viewer",
    ]


class MemberRoleUpdateRequest(BaseModel):
    role_name: Literal[
        "Organization Owner",
        "Security Administrator",
        "Security Analyst",
        "Auditor",
        "Viewer",
    ]


# --- Cloud Accounts ---

class CloudAccountCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    provider: Literal["aws", "azure", "gcp", "demo"]
    account_identifier: str = Field(min_length=2, max_length=255)
    auth_mode: str = Field(min_length=2, max_length=64)
    access_mode: Literal["read_only", "read_write"] = "read_only"
    regions: list[str] = Field(default_factory=list)
    credentials: dict[str, Any] = Field(default_factory=dict)


class CloudCredentialRotateRequest(BaseModel):
    credentials: dict[str, Any] = Field(min_length=1)


class CloudAccountResponse(ORMModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    provider: str
    account_identifier: str
    auth_mode: str
    access_mode: str
    regions: list[str]
    status: str
    health_message: str | None
    granted_permissions: list[str]
    posture_score: float
    last_validated_at: datetime | None
    last_scan_at: datetime | None
    created_at: datetime


# --- Assets ---

class CloudResourceResponse(ORMModel):
    id: uuid.UUID
    cloud_account_id: uuid.UUID
    external_id: str
    name: str
    provider: str
    region: str
    resource_type: str
    configuration: dict[str, Any]
    security_status: str
    risk_score: float
    is_public: bool
    criticality: str
    ownership_metadata: dict[str, Any]
    first_discovered_at: datetime
    last_observed_at: datetime


# --- Rules & Findings ---

class CustomRuleCreateRequest(BaseModel):
    rule_code: str = Field(min_length=3, max_length=120)
    name: str = Field(min_length=3, max_length=255)
    description: str = Field(min_length=5)
    provider: Literal["aws", "azure", "gcp", "demo", "multi"]
    affected_resource_types: list[str] = Field(min_length=1)
    risk_category: Literal["storage", "iam", "network", "compute", "database", "logging"]
    severity: Literal["critical", "high", "medium", "low", "informational"]
    evaluation_mode: Literal["ast", "rego"] = "ast"
    condition_ast: dict[str, Any] | None = None
    rego_policy: str | None = None
    rego_package: str | None = None
    remediation_instructions: str = Field(min_length=5)
    standards_mappings: list[dict[str, str]] = Field(default_factory=list)


class FindingUpdateRequest(BaseModel):
    status: Literal["open", "resolved", "suppressed", "false_positive"]
    suppression_reason: str | None = None


class FindingResponse(ORMModel):
    id: uuid.UUID
    cloud_account_id: uuid.UUID
    resource_id: uuid.UUID | None
    rule_code: str
    source: str
    provider: str
    region: str
    title: str
    description: str
    risk_category: str
    severity: str
    status: str
    risk_score: float
    scoring_breakdown: dict[str, Any]
    remediation_instructions: str
    remediation_action_type: str | None
    standards_mappings: list[dict[str, str]]
    first_detected_at: datetime
    last_observed_at: datetime
    resolved_at: datetime | None


# --- Events, Threat Intel, Incidents ---

class CloudEventIngestItem(BaseModel):
    event_dedup_key: str
    provider: Literal["aws", "azure", "gcp", "demo"]
    region: str = "global"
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
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class CloudEventBatchIngestRequest(BaseModel):
    cloud_account_id: uuid.UUID
    events: list[CloudEventIngestItem] = Field(min_length=1, max_length=500)


class ThreatFeedCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    feed_type: Literal["stix_json", "json_list", "csv", "manual"]
    source_url: str | None = None
    auth_header_name: str | None = None
    auth_header_value: str | None = None
    poll_interval_minutes: int = Field(default=60, ge=5, le=10080)


class ThreatIndicatorCreateRequest(BaseModel):
    indicator_type: Literal["ip", "cidr", "domain", "credential_hash_prefix", "user_agent"]
    indicator_value: str = Field(min_length=2, max_length=512)
    source_name: str = Field(default="manual-analyst", min_length=2, max_length=200)
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    severity: Literal["critical", "high", "medium", "low"] = "high"
    description: str | None = None
    tags: list[str] = Field(default_factory=list)
    expires_in_days: int | None = Field(default=30, ge=1, le=3650)


class ThreatIndicatorUpdateRequest(BaseModel):
    is_false_positive: bool
    false_positive_reason: str | None = None


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    description: str = Field(min_length=5)
    severity: Literal["critical", "high", "medium", "low"]
    affected_asset_ids: list[str] = Field(default_factory=list)
    associated_identities: list[str] = Field(default_factory=list)
    finding_ids: list[uuid.UUID] = Field(default_factory=list)


class IncidentUpdateRequest(BaseModel):
    status: Literal[
        "new", "investigating", "confirmed", "false_positive", "contained", "resolved", "closed"
    ] | None = None
    assigned_to_id: uuid.UUID | None = None
    false_positive_reason: str | None = None
    resolution_note: str | None = None


class InvestigationNoteCreateRequest(BaseModel):
    content: str = Field(min_length=2, max_length=5000)


class IncidentLinkRequest(BaseModel):
    related_incident_id: uuid.UUID
    link_type: str = "related"


# --- AI Investigation ---

class AIInvestigationRequest(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    incident_id: uuid.UUID | None = None
    finding_id: uuid.UUID | None = None
    resource_id: uuid.UUID | None = None


# --- Remediation ---

class RemediationProposeRequest(BaseModel):
    cloud_account_id: uuid.UUID
    resource_id: uuid.UUID
    finding_id: uuid.UUID | None = None
    action_type: str = Field(min_length=3, max_length=80)
    dry_run: bool = True
    parameters: dict[str, Any] = Field(default_factory=dict)


class RemediationApproveRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    justification: str = Field(min_length=5, max_length=2000)
    is_emergency: bool = False


class RemediationExecuteRequest(BaseModel):
    dry_run: bool | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)


# --- Notifications, Reports, Compliance, Integrations, Settings ---

class NotificationChannelCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    channel: Literal["email", "slack", "teams", "webhook"]
    destination: str = Field(min_length=3, max_length=1024)
    signing_secret: str | None = None
    min_severity: Literal["critical", "high", "medium", "low", "informational"] = "high"
    event_types: list[str] = Field(default_factory=list)
    providers: list[str] = Field(default_factory=list)
    suppression_minutes: int = Field(default=30, ge=1, le=1440)
    digest_frequency: Literal["immediate", "hourly", "daily"] = "immediate"
    escalation_minutes: int | None = None


class ReportCreateRequest(BaseModel):
    report_type: Literal[
        "posture",
        "misconfiguration",
        "threat_detection",
        "incident_investigation",
        "compliance",
        "asset_exposure",
        "remediation",
        "executive_summary",
    ]
    title: str = Field(min_length=3, max_length=300)
    format: Literal["pdf", "csv"] = "pdf"
    filters: dict[str, Any] = Field(default_factory=dict)


class ComplianceAssessRequest(BaseModel):
    framework_code: Literal[
        "CIS", "NIST_CSF", "NIST_800_53", "ISO_27001", "SOC2", "PCI_DSS", "GDPR"
    ]
    cloud_account_id: uuid.UUID | None = None


class IntegrationCreateRequest(BaseModel):
    integration_type: Literal["opa", "ai_provider", "siem", "ticketing", "oidc", "object_storage"]
    name: str = Field(min_length=2, max_length=200)
    config_json: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, Any] = Field(default_factory=dict)


class ScheduledScanCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    cloud_account_id: uuid.UUID | None = None
    job_type: Literal["full_scan", "scheduled_report", "threat_feed_sync"] = "full_scan"
    cron_expression: str = Field(default="0 * * * *", min_length=5, max_length=100)
    config_json: dict[str, Any] = Field(default_factory=dict)


class OrganizationSettingsUpdateRequest(BaseModel):
    retention_events_days: int | None = Field(default=None, ge=7, le=3650)
    retention_snapshots_days: int | None = Field(default=None, ge=7, le=3650)
    retention_audit_days: int | None = Field(default=None, ge=30, le=3650)
    ai_provider: Literal["deterministic", "openai", "anthropic", "ollama"] | None = None
    ai_model: str | None = None
    ai_endpoint: str | None = None
    ai_api_key: str | None = None
    require_mfa: bool | None = None
    allow_write_remediation: bool | None = None
    dual_control_emergency_remediation: bool | None = None
    scoring_weights_json: dict[str, float] | None = None
    oidc_config_json: dict[str, Any] | None = None
