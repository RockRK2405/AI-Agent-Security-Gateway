# CLAUDE.md — working notes for AgentWarden

AI Agent Security Gateway: an MCP proxy that allows / denies / redacts / holds tool
calls. Read `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md` and `docs/DECISIONS.md` first.

## Layout
- `core/` — all decision logic. **No `mcp`, `fastapi` or `starlette` imports** (enforced by a test).
- `gateway/` — MCP proxy adapter. `dashboard/` — FastAPI + HTMX. `mock_servers/` — fake MCP servers.
- `agent/` — demo agent (`ollama` or `scripted` mode). `bench/` — AgentDojo adapter + custom suite.
- `policy/` — Rego (v1 syntax, OPA 1.x) + `data.json` + `*_test.rego`. `config/gateway.toml` — registry.

## Commands
```bash
uv sync                                   # install pinned deps
uv run pytest -q                          # tests (OPA tests need docker, or are skipped with a reason)
uv run ruff check . && uv run ruff format --check .
uv run mypy core gateway dashboard agent bench mock_servers
docker run --rm -v $PWD/policy:/p openpolicyagent/opa:1.23.2 test -v /p
docker compose up --build                 # full stack
```

## Rules
- Fail closed: every exception or dependency failure ⇒ deny. Never add a fallback that allows.
- An LLM or detector is never the final authority to allow.
- Never log or store raw secrets. Use `core.scanners.redact()`.
- Every security control gets tests, including bypass attempts. Never weaken a test to make it pass.
- Benchmark numbers come only from files in `results/`. Never estimate or invent results.
- Record major decisions in `docs/DECISIONS.md`.
- Small commits. Do not push without asking the owner.
- No features outside the spec in the project brief.
