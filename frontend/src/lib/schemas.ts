import { z } from "zod";

export const loginSchema = z.object({
  email: z.string().email("Enter a valid work email"),
  password: z.string().min(1, "Password is required"),
  mfa_code: z.string().max(12).optional(),
});

export const registerSchema = z.object({
  full_name: z.string().min(2, "Full name must be at least 2 characters"),
  organization_name: z.string().min(2, "Organization name must be at least 2 characters"),
  email: z.string().email("Valid email required"),
  password: z.string().min(10, "Password must be at least 10 characters"),
});

export const cloudAccountSchema = z.object({
  name: z.string().min(2, "Account display name required"),
  provider: z.enum(["aws", "azure", "gcp", "demo"]),
  account_identifier: z.string().min(2, "Account / Subscription / Project ID required"),
  auth_mode: z.string().min(2),
  access_mode: z.enum(["read_only", "read_write"]).default("read_only"),
  regions_csv: z.string().default("us-east-1"),
  role_arn: z.string().optional(),
  external_id: z.string().optional(),
  tenant_id: z.string().optional(),
  client_id: z.string().optional(),
  client_secret: z.string().optional(),
  service_account_json: z.string().optional(),
});

export const investigationSchema = z.object({
  question: z.string().min(3, "Enter a security question (minimum 3 characters)").max(2000),
  incident_id: z.string().optional(),
  finding_id: z.string().optional(),
  resource_id: z.string().optional(),
});

export const notificationSchema = z.object({
  name: z.string().min(2, "Channel name required"),
  channel: z.enum(["email", "slack", "teams", "webhook"]),
  destination: z.string().min(3, "Email or HTTPS webhook URL required"),
  signing_secret: z.string().optional(),
  min_severity: z.enum(["critical", "high", "medium", "low", "informational"]),
  suppression_minutes: z.coerce.number().int().min(1).max(1440),
});

export const reportSchema = z.object({
  title: z.string().min(3, "Report title required"),
  report_type: z.enum([
    "posture",
    "misconfiguration",
    "threat_detection",
    "incident_investigation",
    "compliance",
    "asset_exposure",
    "remediation",
    "executive_summary",
  ]),
  format: z.enum(["pdf", "csv"]),
});
