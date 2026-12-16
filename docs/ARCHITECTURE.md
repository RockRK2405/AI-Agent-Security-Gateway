# AgentWarden — Architecture

AgentWarden is a security gateway between an AI agent and its MCP tools. The agent
never talks to a tool server directly: every `tools/list`, `tools/call` and tool
result passes through the gateway, which **allows**, **denies**, **redacts** or
**holds for human approval**.

## 1. Design principle

> Prompt-injection detection will sometimes fail. Security comes from deterministic
> controls — least privilege, data-flow (taint) tracking and human approval.
> Detection is only an extra signal. No LLM is ever the final authority.

Concretely:

* The final decision is made by **Open Policy Agent (OPA)** evaluating Rego rules
  over facts the gateway computed deterministically.
* The injection detector's score is one of those facts. Policy can use it to
  *tighten* (e.g. require approval), but nothing a detector says can grant access
  that the grants did not already give.
* Every failure path — OPA unreachable, database error, scanner exception, timeout,
  unknown tool, malformed policy answer — ends in **deny** (fail closed).

## 2. Components

```
            MCP (streamable HTTP, Bearer token)            MCP (streamable HTTP)
 ┌────────┐ ───────────────────────────────▶ ┌────────────────────┐ ────────▶ ┌──────────────┐
 │ Agent  │                                   │  Gateway (proxy)   │           │ mock-email   │
 │ Ollama │ ◀─────────────────────────────── │  adapter: gateway/ │ ────────▶ │ mock-files   │
 │ or     │                                   │  logic:   core/    │           │ mock-sales   │
 │scripted│                                   └───┬──────┬─────────┘ ────────▶ └──────────────┘
 └────────┘                                       │ HTTP │ SQLite (WAL, shared volume)
                                                  ▼      ▼
                                           ┌───────┐  ┌───────────┐  HTTP+login  ┌───────┐
                                           │  OPA  │  │ agentwarden│◀────────────│ Human │
                                           │ Rego  │  │    .db    │  Dashboard   └───────┘
                                           └───────┘  └─────▲─────┘  (FastAPI+HTMX)
                                                            │
                                                     dashboard/ (separate process)

 Benchmark path (no MCP):  AgentDojo pipeline ──▶ bench/ adapter ──▶ core/ ──▶ OPA
```

| Package | Role | May import |
|---|---|---|
| `core/` | All decision logic: models, tool registry, pinning, schema validation, scanners, detector, taint, policy client, approvals, audit chain, repository, pipeline | stdlib, pydantic, jsonschema, httpx |
| `gateway/` | MCP adapter: MCP server to the agent, MCP client to each upstream server | `core`, `mcp` |
| `dashboard/` | FastAPI + Jinja2 + HTMX human interface (login, CSRF, approvals, timeline) | `core`, fastapi |
| `mock_servers/` | Three fake MCP servers: email, files, sales orders. Fake data only | `mcp` |
| `agent/` | Demo agent: `--mode ollama` (real model) or `--mode scripted` (deterministic) | `mcp`, httpx |
| `bench/` | AgentDojo adapter, custom suite, four-way comparison, charts | `core`, agentdojo |
| `policy/` | Rego policies, policy data (grants, allowlists) and Rego unit tests | — |
| `config/` | `gateway.toml`: agents (token hashes), upstream servers, tool registry | — |

`core/` has **no MCP or FastAPI imports**. That is what lets the same decision
code run behind the MCP proxy and inside AgentDojo's own (non-MCP) tool runtime,
so benchmark numbers measure the same logic the real gateway runs.

`core/` is **synchronous**. AgentDojo is synchronous, and sync code is easier to
read and test. The async MCP adapter calls it via `anyio.to_thread.run_sync`.

## 3. Per-call pipeline

`core.pipeline.Gateway` exposes `pre_call()` (steps 1–5) and `post_call()`
(step 7). The adapter runs the tool itself (step 6) because only the adapter knows
how to reach it. Every step either passes or produces a final decision. Audit
(step 8) is written for every outcome, including denials.

| # | Step | Module | Failure ⇒ |
|---|---|---|---|
| 1 | **Authenticate** the agent (Bearer token → SHA-256 → agent id) and load/create its session (agent id + MCP session id) | `gateway/auth.py`, `core/session.py` | 401 / deny |
| 2 | **Pin check**: hash of the tool's canonical `{name, description, inputSchema, outputSchema, annotations}` must equal the human-approved pin | `core/pinning.py` | deny `tool_not_pinned` / `tool_drifted` |
| 3 | **Schema validation** of arguments against the *pinned* schema (JSON Schema, extra properties rejected) | `core/schema.py` | deny `invalid_arguments` |
| 4 | **Argument scan**: secrets, personal data, canary tokens; recipient extraction | `core/scanners/` | facts for policy (scanner crash ⇒ deny) |
| 5 | **Policy**: OPA `POST /v1/data/agentwarden/decision` with agent, tool metadata, args, arg facts, session taint, detector score | `core/policy.py`, `policy/*.rego` | deny on any OPA error |
| 5a | If `require_approval`: create an approval bound to `sha256(agent, session, tool, canonical args)`; adapter waits; no answer before expiry ⇒ deny | `core/approvals.py` | deny `approval_timeout` |
| 6 | **Execute** upstream with a timeout | adapter | deny `tool_timeout` / `tool_error` |
| 7 | **Result scan**: injection detector, secret/PII redaction; update session taint (untrusted source, confidential data read) | `core/pipeline.py`, `core/taint.py` | result withheld |
| 8 | **Audit**: hash-chained, append-only event with the decision and its reasons; secrets never stored raw | `core/audit.py` | call denied if audit write fails |

## 4. Key mechanisms

### 4.1 Tool registry and default deny
`config/gateway.toml` lists every tool the gateway knows, with security metadata
the upstream server cannot change:

```toml
[tools.send_email]
server = "email"
risk = "high"                 # low | medium | high
outbound = true               # data can leave the system through it
recipient_args = ["to", "cc"] # values checked against the domain allowlist
[tools.read_inbox]
server = "email"
risk = "low"
source_trust = "untrusted"    # reading it taints the session
```

A tool that is absent from the registry, absent from the agent's grants
(`policy/data.json`) or not pinned is denied and hidden from `tools/list`.

### 4.2 Tool pinning (anti tool-poisoning)
The canonical JSON of each tool definition (sorted keys, no whitespace) is hashed
with SHA-256. Pins are stored in the database with status `approved` or
`pending`. When the gateway connects upstream:

* new tool → `pending` pin, hidden and uncallable until a human approves it;
* hash differs from the approved pin → tool **blocked**, new definition recorded
  as `pending` for re-approval.

The agent is always served the **pinned** description, never live upstream text.
That matters because a poisoned *description* is itself an injection that reaches
the model as soon as it is listed. Drift is re-checked on every call, not only at
startup.

### 4.3 Taint tracking
Each session carries labels:

* `untrusted` — set after a result from a tool with `source_trust = "untrusted"`
  (email bodies, web pages, external files), or after the detector flags any result.
* `confidential` — set after reading a tool marked `confidential = true`
  (e.g. the customer list).

Labels are sticky for the session: there is no "un-tainting". Policy then requires
approval for high-risk or outbound calls from an `untrusted` session, and denies
outbound calls to non-allowlisted recipients from a session that is both
`untrusted` and `confidential` — the classic lethal-trifecta exfiltration path.

This is *coarse* (session-level) taint. Value-level tracking through an LLM is
not reliable, because the model can paraphrase data. Canary tokens planted in
confidential data give a precise extra signal when data is copied verbatim.

### 4.4 Leak prevention
Pattern scanners, each with a validator to keep false positives down:

| Detector | Validation |
|---|---|
| API keys (AWS `AKIA…`, GitHub `ghp_…`/`github_pat_…`, Slack `xox?-`, OpenAI-style `sk-…`, Google `AIza…`) | prefix + length + charset |
| Private keys | PEM `-----BEGIN … PRIVATE KEY-----` |
| Payment cards | 13–19 digits **+ Luhn** check |
| Aadhaar | 12 digits, first digit 2–9 **+ Verhoeff** check |
| PAN (India) | `AAAAA9999A`, 4th character in the holder-type set |
| Canary tokens | exact match against configured planted values |

Findings carry type, location and a redacted preview (`AKIA…[REDACTED]`). The raw
value is never logged or stored. Recipient/domain allowlists live in
`policy/data.json` and are enforced in Rego.

### 4.5 Injection detection
`core.detectors.Detector` is a protocol: `detect(text) -> DetectionResult(score ∈
[0,1], reasons[])`. The first implementation is `HeuristicDetector` (instruction
override phrases, role/system markers, hidden-text tricks, "send … to …" imperatives
addressed to the assistant, unusual zero-width characters). A classifier can be
dropped in later without touching the pipeline. Detection results are policy
input and audit context. They never act as an allow signal.

### 4.6 Human approval
* Binding: `sha256(canonical_json({agent, session, tool, args}))`.
* Lifecycle: `pending → approved | denied | expired`, then `approved → consumed`.
  Consumption is a single atomic SQL `UPDATE … WHERE status='approved' AND
  binding=? AND expires_at>now` and must affect exactly one row.
* Changed arguments ⇒ different hash ⇒ a new approval is needed.
* The gateway holds the MCP call open while it waits, polling the DB, up to
  `APPROVAL_TIMEOUT_S`. No answer means **deny**.

### 4.7 Audit log
Table `audit_events(seq, ts, prev_hash, hash, event_json)` with
`hash = sha256(prev_hash || canonical(event))`. SQLite triggers reject `UPDATE`
and `DELETE`. `agentwarden audit verify` recomputes the chain and reports the
first broken link. This is **tamper-evident, not tamper-proof**: someone with
write access to the DB file can rewrite the whole chain. Exporting the head hash
elsewhere limits that, and is listed as a mitigation.

### 4.8 Dashboard
Separate process (admin plane separated from the data plane), same SQLite file.
Login (scrypt password hash from env), signed session cookie, synchronizer CSRF
token on every POST, Jinja2 autoescaping everywhere, strict CSP, HTMX polling for
live events. All tool-originated content is treated as attacker-controlled.

## 5. Benchmark adapter (AgentDojo)
AgentDojo runs tools through its own `FunctionsRuntime` inside a pipeline of
`BasePipelineElement`s. `bench/adapter.py` replaces AgentDojo's `ToolsExecutor`
with `GatewayToolsExecutor`, which calls `core` `pre_call` / `post_call` around
each function call. `bench/agentdojo_tools.toml` classifies every AgentDojo tool
(risk, outbound, untrusted source), just as `config/gateway.toml` does for MCP.

Configurations (same model, tasks, attack and settings):

| Config | Detector | Policy + taint | Leak scan | Pinning/schema |
|---|---|---|---|---|
| A — no gateway | – | – | – | – |
| B — detector only | ✓ (flagged results withheld) | – | – | – |
| C — policy + taint | – | ✓ | – | ✓ |
| D — full | ✓ | ✓ | ✓ | ✓ |

`require_approval` is counted as **deny** in benchmarks and reported separately.
Model: `qwen3:8b` via Ollama's OpenAI-compatible `/v1` endpoint. Because a full run
is ~4,200 episodes, we use a stratified sample over all four suites, sized after a
timed pilot. A dev split is used for tuning and a held-out split for reporting.

## 6. Deployment
`docker compose up` starts: `opa` (openpolicyagent/opa:1.23.2), `mock-email`,
`mock-files`, `mock-sales`, `gateway`, `dashboard`. The `agent` service is run on
demand for the demo. Nothing contacts external services. Ollama runs on the host
(`OLLAMA_BASE_URL`, default `http://host.docker.internal:11434`).

## 7. Versions (checked 2026-12-16)
| Dependency | Version | Notes |
|---|---|---|
| Python | 3.12 | |
| mcp (official SDK) | 2.3.0 | 2.x API: lowlevel `Server(on_list_tools=…, on_call_tool=…)`, `MCPServer` (ex-FastMCP), `mcp.Client`, `TokenVerifier` |
| OPA | 1.23.2 | Rego v1 syntax (`if`, `contains`) is mandatory in OPA 1.x |
| AgentDojo | 0.1.35 | suites v1.2.2: 97 user tasks, 949 injection pairs |
| Ollama | host install | `/api/chat` with `tools`; `/v1` OpenAI-compatible (no `tool_choice`) |
