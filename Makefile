UV ?= uv

.PHONY: install check test-db up down traces

install:
	$(UV) sync --all-extras

test-db: # a throwaway PostgreSQL for the tests, on 127.0.0.1:55432
	docker run -d --rm --name corvane-test-db -e POSTGRES_PASSWORD=testadmin \
		-p 127.0.0.1:55432:5432 postgres:17.6-alpine

check:
	$(UV) run ruff check .
	$(UV) run ruff format --check .
	$(UV) run mypy
	$(UV) run pytest --cov --cov-fail-under=85

up: # needs .env; API on :8000, UI on :8501
	docker compose up --build -d

down:
	docker compose down

traces:
	$(UV) run python evaluation/record_traces.py evaluation/results/traces.json
