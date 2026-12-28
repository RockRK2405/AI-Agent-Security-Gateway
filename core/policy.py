"""Policy decisions come from OPA. Any failure to get a well-formed answer means deny."""

from __future__ import annotations

from typing import Any, Protocol

import httpx

from core.models import Action, Decision

DECISION_PATH = "/v1/data/agentwarden/decision"


class PolicyEngine(Protocol):
    def evaluate(self, policy_input: dict[str, Any]) -> Decision: ...


class OPAPolicyEngine:
    def __init__(self, base_url: str, timeout_s: float = 2.0) -> None:
        self.url = base_url.rstrip("/") + DECISION_PATH
        self._client = httpx.Client(timeout=timeout_s)

    def evaluate(self, policy_input: dict[str, Any]) -> Decision:
        try:
            resp = self._client.post(self.url, json={"input": policy_input})
            resp.raise_for_status()
            return parse_decision(resp.json())
        except Exception as exc:  # fail closed on any error, including bad JSON
            return Decision.deny("policy_error", type(exc).__name__)


def parse_decision(body: Any) -> Decision:
    """Strictly parse OPA's response. Anything unexpected is a deny."""
    if not isinstance(body, dict) or "result" not in body:
        return Decision.deny("policy_error", "undefined_decision")
    result = body["result"]
    if not isinstance(result, dict):
        return Decision.deny("policy_error", "malformed_decision")
    action = result.get("action")
    reasons = result.get("reasons", [])
    if action not in {a.value for a in Action} or not isinstance(reasons, list):
        return Decision.deny("policy_error", "malformed_decision")
    return Decision(action=Action(action), reasons=tuple(sorted(str(r) for r in reasons)))
