.PHONY: help start demo demo-seed check dev-up dev-down migrate backend-test frontend-build backup

help:
	@echo "CloudSentinel Makefile targets:"
	@echo "  start          Interactive check/install/.env wizard and full SQLite start"
	@echo "  demo           Seed realistic Demo Cloud Target and start full stack (SQLite)"
	@echo "  demo-seed      Seed/reset Demo Cloud Target data into SQLite database"
	@echo "  check          Verify system requirements, packages, and .env (--check-only)"
	@echo "  dev-up         Start Docker Compose stack"
	@echo "  dev-down       Stop Docker Compose stack"
	@echo "  migrate        Run Alembic SQLite database migrations"
	@echo "  backend-test   Run backend unit, integration, security, and E2E tests"
	@echo "  frontend-build Run frontend typecheck, lint, and production build"
	@echo "  backup         Create compressed online SQLite database backup"

start:
	python3 start.py

demo:
	python3 start.py --yes --demo

demo-seed:
	cd backend && PYTHONPATH=. python3 ../scripts/demo_target.py --reset

check:
	python3 start.py --check-only

dev-up:
	docker compose up --build -d

dev-down:
	docker compose down

migrate:
	cd backend && alembic upgrade head

backend-test:
	cd backend && PYTHONPATH=. pytest -v

frontend-build:
	cd frontend && npm run typecheck && npm run lint && npm run build

backup:
	python3 scripts/sqlite_ops.py backup
