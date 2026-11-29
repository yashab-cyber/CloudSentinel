# Contributing to CloudSentinel

Thank you for contributing to CloudSentinel! Please read the full contribution guide in [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) and review [SECURITY.md](SECURITY.md) before submitting code.

## Quick Contributor Workflow

1. Fork and branch from `main` (`feat/<topic>`, `fix/<topic>`, `sec/<topic>`).
2. Follow the modular boundaries:
   - Cloud provider SDK/API logic belongs exclusively in `backend/app/adapters/cloud/`.
   - Security policies belong in `backend/app/engines/detection/` or `policies/rego/`.
   - Outbound network requests must use `backend/app/core/ssrf.py`.
3. Never commit secrets, `.env` files, private keys, or live cloud credentials.
4. Run verification checks before opening a PR:
   - `cd backend && PYTHONPATH=. pytest -v`
   - `cd frontend && npm run typecheck && npm run build`
5. Update relevant documentation under `docs/` and `README.md`.
