## Summary

Describe the change, its motivation, and affected CloudSentinel components (API, workers, detection engine, AI investigation, frontend, or infrastructure).

## Type of Change

- [ ] Bug fix (non-breaking change addressing an issue)
- [ ] New feature or cloud provider capability
- [ ] New detection rule / OPA Rego policy
- [ ] Security hardening or RBAC / tenant isolation improvement
- [ ] Documentation or infrastructure update

## Security & Safety Checklist

- [ ] No plaintext secrets, API keys, private keys, or `.env` files are included.
- [ ] All new API endpoints enforce backend RBAC (`require_permission(...)`) and tenant scoping (`organization_id`).
- [ ] Outbound URLs use `app/core/ssrf.py` (`safe_http_request` / `validate_outbound_url`).
- [ ] Cloud account changes maintain read-only defaults and prohibit root credentials.
- [ ] AI investigation changes preserve `<untrusted_cloud_data>` fencing and deterministic evidence grounding.
- [ ] Remediation changes preserve approval gates, dry-run support, and provider confirmation.

## Verification

- [ ] `cd backend && PYTHONPATH=. pytest -v`
- [ ] `cd frontend && npm run typecheck && npm run build`
- [ ] Documentation updated (`README.md`, `docs/`)
