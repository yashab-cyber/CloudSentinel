# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

CloudSentinel is a security platform, and we take every security report seriously.

**Do NOT open a public GitHub issue for security vulnerabilities.**

Please report vulnerabilities privately using **GitHub Security Advisories** (`Security` -> `Advisories` -> `New draft security advisory`) or contact the repository maintainer directly.

Include as much detail as possible:
- Affected component (API route, cloud adapter, cryptographic envelope, RBAC, SSRF filter, frontend, or container manifest)
- Reproduction steps or proof-of-concept
- Potential impact (cross-tenant access, privilege escalation, credential leakage, SSRF, prompt injection bypass, unauthorized remediation)

## Core Security Guarantees

- Cloud integrations strictly default to `read_only` access and reject root credentials.
- Cloud credentials, webhook secrets, and AI API keys are encrypted at rest with AES-256-GCM envelope encryption (`EnvelopeCrypto`) bound to `organization_id` via AAD.
- Every tenant-owned API route enforces backend RBAC (`require_permission()`) and database-level `organization_id` filtering.
- All outbound HTTP calls from Threat Intel feeds, AI providers, and notification webhooks pass through `app/core/ssrf.py`.
- Remediations require explicit authorization, approval (with dual-control for emergency changes), and provider verification.
