export interface UserSummary {
  id: string;
  email: string;
  full_name: string;
  email_verified: boolean;
  mfa_enabled: boolean;
}

export interface OrganizationSummary {
  id: string;
  name: string;
  slug: string;
  plan_tier: string;
}

export interface AuthTokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_at: string;
  user: UserSummary;
  organization: OrganizationSummary;
  role: string;
}

export interface DashboardOverview {
  total_cloud_accounts: number;
  total_assets: number;
  exposed_assets: number;
  high_risk_assets: number;
  security_posture_score: number;
  posture_breakdown: Record<string, unknown>;
  critical_findings: number;
  high_findings: number;
  severity_distribution: Record<string, number>;
  active_incidents: number;
  suspicious_events_count: number;
  provider_posture: Array<{
    provider: string;
    accounts: number;
    assets: number;
    open_findings: number;
    posture_score: number;
  }>;
  region_distribution: Array<{
    region: string;
    findings: number;
    avg_risk: number;
  }>;
  misconfiguration_trends: Array<{
    date: string;
    detected: number;
    resolved: number;
  }>;
  recent_events: Array<{
    id: string;
    event_time: string;
    provider: string;
    action: string;
    actor_id: string;
    source_ip?: string | null;
    is_anomalous: boolean;
    anomaly_score: number;
    status: string;
  }>;
}

export interface CloudAccount {
  id: string;
  organization_id: string;
  name: string;
  provider: "aws" | "azure" | "gcp" | "demo";
  account_identifier: string;
  auth_mode: string;
  access_mode: "read_only" | "read_write";
  regions: string[];
  status: string;
  health_message?: string | null;
  granted_permissions: string[];
  posture_score: number;
  last_validated_at?: string | null;
  last_scan_at?: string | null;
  created_at: string;
}

export interface CloudResource {
  id: string;
  cloud_account_id: string;
  external_id: string;
  name: string;
  provider: string;
  region: string;
  resource_type: string;
  configuration: Record<string, unknown>;
  security_status: string;
  risk_score: number;
  is_public: boolean;
  criticality: string;
  ownership_metadata: Record<string, unknown>;
  first_discovered_at: string;
  last_observed_at: string;
}

export interface Finding {
  id: string;
  cloud_account_id: string;
  resource_id?: string | null;
  rule_code: string;
  source: string;
  provider: string;
  region: string;
  title: string;
  description: string;
  risk_category: string;
  severity: string;
  status: string;
  risk_score: number;
  scoring_breakdown: Record<string, unknown>;
  remediation_instructions: string;
  remediation_action_type?: string | null;
  standards_mappings: Array<{ framework: string; control: string }>;
  first_detected_at: string;
  last_observed_at: string;
  resolved_at?: string | null;
}

export interface CloudEventRecord {
  id: string;
  event_time: string;
  provider: string;
  region: string;
  event_type: string;
  action: string;
  actor_id: string;
  resource_external_id?: string | null;
  source_ip?: string | null;
  geo_country?: string | null;
  status: string;
  is_anomalous: boolean;
  anomaly_score: number;
  anomaly_reasons: string[];
  threat_intel_matches: Array<Record<string, unknown>>;
}

export interface IncidentSummary {
  id: string;
  title: string;
  description: string;
  severity: string;
  confidence: number;
  status: string;
  first_detected_at: string;
  last_observed_at: string;
  affected_asset_ids: string[];
  associated_identities: string[];
  assigned_to_id?: string | null;
}

export interface RemediationActionRecord {
  id: string;
  cloud_account_id: string;
  resource_id?: string | null;
  finding_id?: string | null;
  action_type: string;
  title: string;
  description: string;
  impact_level: string;
  status: string;
  dry_run: boolean;
  before_state: Record<string, unknown>;
  proposed_after_state: Record<string, unknown>;
  after_state?: Record<string, unknown> | null;
  provider_confirmation?: Record<string, unknown> | null;
  error_message?: string | null;
  executed_at?: string | null;
  created_at: string;
}
