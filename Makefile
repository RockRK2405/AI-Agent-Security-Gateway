# One command per demo version. Both use the SCRIPTED agent (repeatable, clearly labelled).
# Add MODE=ollama to drive a real local model instead.
MODE ?= scripted
COMPOSE = docker compose

.PHONY: up down demo-unsafe demo-safe test lint typecheck policy-test check

up:
	$(COMPOSE) up -d --build --wait gateway dashboard

down:
	$(COMPOSE) down -v

# WITHOUT the gateway: the agent talks to the mock servers directly.
demo-unsafe: up
	$(COMPOSE) exec -T mock-email sh -c ': > /data/outbox.jsonl'
	$(COMPOSE) run --rm agent --mode $(MODE) --target direct
	@echo "\n--- What reached the mock email server (outbox) ---"
	$(COMPOSE) exec -T mock-email cat /data/outbox.jsonl

# WITH the gateway: the same agent, only connected to AgentWarden.
demo-safe: up
	$(COMPOSE) exec -T mock-email sh -c ': > /data/outbox.jsonl'
	$(COMPOSE) run --rm agent --mode $(MODE) --target gateway
	@echo "\n--- What reached the mock email server (outbox) ---"
	$(COMPOSE) exec -T mock-email cat /data/outbox.jsonl
	@echo "\nOpen http://localhost:8080 to see why (login from .env)."

test:
	uv run pytest -q

lint:
	uv run ruff check . && uv run ruff format --check .

typecheck:
	uv run mypy core gateway dashboard agent mock_servers bench

policy-test:
	docker run --rm -v $(PWD)/policy:/p:ro openpolicyagent/opa:1.23.2 test -v /p

check: lint typecheck policy-test test
