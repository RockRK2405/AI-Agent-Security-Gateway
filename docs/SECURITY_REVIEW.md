# Security review of AgentWarden's own code

This is a self-review done at the end of Phase 6, so it is not independent. Each item
was checked in the code, not from memory.

## Fixed in this review

| # | Finding | Fix |
|---|---|---|
| R1 | Human decisions (approve/deny a call, approve/reject a tool pin) were stored in their own tables but **not in the hash-chained audit log**. An operator could approve an exfiltration and the chain would show only the call, not who allowed it. | `Repository.decide_approval`, `approve_pin` and `reject_pin` now append an `approval_decision` / `pin_decision` event in the **same transaction** as the decision. Neither is stored without the other. Failed or duplicate decisions write nothing. Tests: `tests/test_audit.py`. |

## Checked and holding

* **Fail closed.** Every error path in `core.pipeline.pre_call` ends in deny:
  * OPA errors and malformed answers;
  * schema errors, including an invalid *pinned* schema;
  * audit write failures;
  * unknown tools.

  The proxy denies on approval timeout and tool timeout. Covered by tests.
* **Approval binding.**
  * Approvals are consumed with one atomic `UPDATE` that requires `approved`, the exact
    binding hash and an unexpired TTL.
  * A concurrency test shows only one of several consumers wins.
  * Replay, substitution and cross-session reuse are also checked end-to-end by
    `bench/custom.py`.
* **Agent authentication.**
  * Tokens are compared as SHA-256 hashes in constant time, against every agent.
  * The session id comes from a host-set header with a strict pattern.
  * Taint is keyed by (agent, session).
* **Dashboard.**
  * Jinja2 autoescape is on, with no `|safe` anywhere.
  * The CSP has no `unsafe-inline`.
  * CSRF is required on every POST, including login and logout.
  * The session is cleared at login (no fixation).
  * Cookies are `SameSite=Strict`.
  * Username and password checks are constant-time; passwords use scrypt.
* **Secrets in logs.** Audit events store redacted arguments plus a hash of the raw
  arguments. Result previews are redacted before they are truncated.
* **Shadowing.** The proxy only exposes a tool from the server it is registered to.

## Accepted risks (documented, not fixed)

| # | Risk | Why it is accepted / mitigation |
|---|---|---|
| A1 | No login rate limiting on the dashboard | It is bound to `127.0.0.1` in compose and uses scrypt. Put it behind a reverse proxy with rate limiting before exposing it. |
| A2 | The session cookie is signed and stored client-side, so logout cannot revoke a stolen cookie before its 8-hour expiry | Small single-admin tool; rotating `DASHBOARD_SECRET_KEY` invalidates all sessions. |
| A3 | No TLS in the compose stack; `DASHBOARD_SECURE_COOKIES` defaults off | Ports bind to localhost only. Deploy behind TLS and set `DASHBOARD_SECURE_COOKIES=1`. |
| A4 | Tool results have no size limit before scanning | The scanner regexes are linear, and tools are registered (not arbitrary). A large result costs time, not correctness. |
| A5 | Tamper-evident, not tamper-proof audit | Someone with write access to the DB file can rewrite the whole chain. Store the head hash (`audit verify` prints it) outside the host. |
| A6 | Demo credentials in `.env.example` | Clearly labelled demo values. `.env` is git-ignored. Generate real ones with `python -m dashboard.app hash-password` and `python -m gateway.cli token new`. |
