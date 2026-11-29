.PHONY: help dev-up dev-down backend-test frontend-build migrate backup

help:
	@echo "CloudSentinel Makefile targets:"
	@echo "  dev-up         Start full stack with Docker Compose"
	@echo "  dev-down       Stop Docker Compose stack"
	@echo "  migrate        Run Alembic database migrations"
	@echo "  backend-test   Run backend unit, integration, security, and E2E tests"
	@echo "  frontend-build Typecheck and build Next.js frontend"
	@echo "  backup         Run PostgreSQL backup script"

dev-up:
	docker compose up --build -d

dev-down:
	docker compose down

migrate:
	cd backend && alembic upgrade head

backend-test:
	cd backend && PYTHONPATH=. pytest -v

frontend-build:
	cd frontend && npm run typecheck && npm run build

backup:
	bash scripts/backup_postgres.sh
