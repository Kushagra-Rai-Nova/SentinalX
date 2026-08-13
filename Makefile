.PHONY: help up down build logs migrate seed test lint format security-check

help:
	@echo "SentinelX Development Commands"
	@echo "  make up              Start all services"
	@echo "  make down            Stop all services"
	@echo "  make build           Build all containers"
	@echo "  make logs            View service logs"
	@echo "  make migrate         Run database migrations"
	@echo "  make seed            Load development data"
	@echo "  make test            Run all tests"
	@echo "  make test-backend    Run backend tests only"
	@echo "  make lint            Run all linting"
	@echo "  make format          Format all code"
	@echo "  make security-check  Security audit"

up:
	docker compose up -d

down:
	docker compose down

build:
	docker compose build

logs:
	docker compose logs -f

migrate:
	docker compose exec backend alembic upgrade head

seed:
	docker compose exec backend python -m app.seed

test:
	cd backend && pytest -v

test-backend:
	cd backend && pytest -v

lint:
	cd backend && ruff check .
	cd backend && black --check .
	cd frontend && npx eslint src/

format:
	cd backend && black .
	cd backend && ruff check --fix .
	cd frontend && npx prettier --write "src/**/*.{ts,tsx}"

security-check:
	cd backend && pip-audit

# Dev helpers
backend-shell:
	docker compose exec backend /bin/bash

frontend-shell:
	docker compose exec frontend /bin/sh

psql:
	docker compose exec postgres psql -U sentinelx -d sentinelx
