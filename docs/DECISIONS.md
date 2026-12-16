# Decisions

Each entry: what we chose, the alternative, and why.

### D1. Decision logic in a framework-free `core/` package
* **Chose:** `core/` with no MCP/FastAPI imports; thin adapters for MCP and AgentDojo.
* **Alternative:** put logic inside the MCP proxy handlers.
* **Why:** AgentDojo does not speak MCP. A shared core means the benchmark
  measures exactly the code that runs in production, and it is easy to unit test.

### D2. `core/` is synchronous
* **Chose:** sync core; the async MCP adapter calls it via `anyio.to_thread`.
* **Alternative:** async core.
* **Why:** AgentDojo is sync, `sqlite3` is sync, and sync code is simpler to read
  and test. The thread hop costs well under 1 ms, which our latency numbers measure.

### D3. OPA as the policy engine, called over HTTP
* **Chose:** OPA 1.23.2 container, `POST /v1/data/agentwarden/decision`.
* **Alternative:** Python `if` rules, or embedding OPA via WASM.
* **Why:** the spec requires OPA. HTTP keeps policy separately deployable and
  testable with `opa test`. Python computes *facts* (scanner findings, recipient
  domains, taint), and Rego makes the *decision*.

### D4. Coarse, session-level taint (+ canaries)
* **Chose:** sticky session labels `untrusted` and `confidential`.
* **Alternative:** fine-grained value-level taint tracking.
* **Why:** data passes through an LLM that can paraphrase it, so value-level
  tracking gives false confidence. Session-level taint is deterministic and easy
  to explain. Canary tokens add precise detection of verbatim copying.

### D5. Agent sees pinned tool definitions, not live upstream ones
* **Chose:** `tools/list` returns the approved, pinned definition. Drift blocks the tool.
* **Alternative:** only check the hash at call time.
* **Why:** a poisoned description is itself a prompt injection that reaches the
  model at listing time, before any call.

### D6. Approval: hold the call open, poll the DB, deny on timeout
* **Chose:** the gateway keeps the MCP request open for up to `APPROVAL_TIMEOUT_S`
  (default 120 s), polling SQLite.
* **Alternative:** return "pending" to the agent and require a retry.
* **Why:** simpler agent behaviour, "no response means deny" falls out naturally,
  and the binding hash still prevents replay. Polling avoids cross-process
  signalling between the gateway and dashboard containers.

### D7. Dashboard as a separate process
* **Chose:** separate FastAPI process sharing the SQLite file (WAL mode).
* **Alternative:** mount the dashboard in the gateway process.
* **Why:** separates the admin plane from the data plane. A dashboard bug cannot
  crash the proxy, and the two can be exposed on different networks.

### D8. HTMX polling instead of SSE/WebSockets for "live" events
* **Chose:** `hx-trigger="every 2s"` partial refresh.
* **Alternative:** Server-Sent Events.
* **Why:** a few lines of code, no long-lived connections, and fast enough for a
  human operator.

### D9. Packaging with uv + `uv.lock`
* **Chose:** uv, one `pyproject.toml`, committed hash-pinned lockfile.
* **Alternative:** pip + `requirements.txt` with hashes.
* **Why:** exact reproducible pins, fast CI (approved by the project owner).

### D10. Config in TOML
* **Chose:** `config/gateway.toml` read with stdlib `tomllib`.
* **Alternative:** YAML.
* **Why:** no extra dependency, no YAML parsing pitfalls.

### D11. Streamable HTTP everywhere
* **Chose:** agent→gateway and gateway→mock servers use MCP streamable HTTP.
* **Alternative:** stdio.
* **Why:** HTTP carries a Bearer token (agent identity) and works across Docker
  containers. Tests connect in-process with `mcp.Client(server)`.

### D12. Benchmark model and sampling
* **Chose:** `qwen3:8b` on the owner's GPU via Ollama; a stratified sample of
  AgentDojo v1.2.2 sized from a timed pilot.
* **Alternative:** the full 4,200-episode run.
* **Why:** compute budget. Sample sizes and 95% Wilson CIs are always reported.

### D13. Gateway sessions come from a host-set header, not from MCP
* **Chose:** the agent host sends `X-AgentWarden-Session: <id>` with every request.
  Taint state is keyed by (authenticated agent, session id). Requests without it are refused.
* **Alternative:** the MCP `Mcp-Session-Id`.
* **Why:** protocol 2026-07-28 (SDK 2.3.0) removed protocol sessions: each request
  is a self-contained POST. The *host* (not the model) owns the session id, so
  injected text cannot change it. Residual risk: a compromised host can start a fresh
  session to shed taint (recorded in the threat model).

### D14. Re-list upstream tools on every call
* **Chose:** `list_tools(cache_mode="bypass")` on the owning server before every call.
* **Alternative:** trust a cached listing or `tools/list_changed` notifications.
* **Why:** a malicious server need not announce a change. One extra local round
  trip is included in our measured latency.

### D15. A scripted "oracle" agent as the first evaluation
* **Chose:** an agent that replays AgentDojo's ground-truth calls for the user task and
  then obeys every injected instruction, run through the same gateway code.
* **Alternative:** only the LLM run.
* **Why:** it is model-free and reproducible in minutes. It measures the controls in the
  worst case (an agent that always falls for the injection). It is NOT a measure of a
  real model; the qwen3:8b run is separate and needs the owner's GPU.

### D16. Freeze classification and policy before the held-out run
* **Chose:** tune tool classification and rules on the dev split (30% of user tasks,
  sha256-ranked) and report only the test split.
* **Alternative:** tune on everything.
* **Why:** tuning on the reported tasks overstates results. The one change made after
  looking at dev (`get_webpage` treated as outbound) is noted in the TOML and in
  `docs/EVALUATION.md`.
