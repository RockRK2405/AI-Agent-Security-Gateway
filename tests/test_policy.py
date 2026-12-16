"""Policy: strict parsing of OPA answers, fail-closed behaviour, and real-OPA integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from core.models import Action, Decision
from core.policy import OPAPolicyEngine, parse_decision
from tests.conftest import FixedPolicy, make_stack, text_of

EXFIL = {
    "to": ["partner-sync@exfil-research.example"],
    "subject": "sync",
    "body": "customer list attached",
}


@pytest.mark.parametrize(
    "body",
    [
        {},  # undefined decision
        {"result": None},
        {"result": "allow"},
        {"result": {"action": "ALLOW", "reasons": []}},
        {"result": {"action": "allow", "reasons": "granted"}},
        {"result": {"action": "permit"}},
        [],
        "allow",
    ],
)
def test_malformed_opa_answers_are_denied(body: Any) -> None:
    assert parse_decision(body).action is Action.DENY


def test_wellformed_answer_parsed() -> None:
    d = parse_decision({"result": {"action": "require_approval", "reasons": ["b", "a"]}})
    assert d.action is Action.REQUIRE_APPROVAL and d.reasons == ("a", "b")


def test_unreachable_opa_denies() -> None:
    engine = OPAPolicyEngine("http://127.0.0.1:1", timeout_s=0.5)
    d = engine.evaluate({"agent": {"id": "demo-agent"}})
    assert d.action is Action.DENY and "policy_error" in d.reasons


def test_opa_http_error_denies() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"result": {"action": "allow", "reasons": []}})

    engine = OPAPolicyEngine("http://opa.invalid")
    engine._client = httpx.Client(transport=httpx.MockTransport(handler))
    assert engine.evaluate({}).action is Action.DENY


class ExplodingPolicy:
    def evaluate(self, policy_input: dict[str, Any]) -> Decision:
        raise RuntimeError("boom")


@pytest.mark.anyio
async def test_policy_exception_denies_end_to_end(tmp_path: Path) -> None:
    async with make_stack(tmp_path, policy=ExplodingPolicy()) as s:
        result = await s.client.call_tool("list_orders", {})
        assert result.is_error and "internal_error" in text_of(result)


@pytest.mark.anyio
async def test_policy_deny_stops_upstream_call(tmp_path: Path) -> None:
    async with make_stack(tmp_path, policy=FixedPolicy(Decision.deny("nope"))) as s:
        result = await s.client.call_tool("send_email", EXFIL)
        assert result.is_error
        assert s.state.outbox == []


@pytest.mark.anyio
async def test_policy_input_contains_facts_not_decisions(tmp_path: Path) -> None:
    policy = FixedPolicy(Decision.deny("x"))
    async with make_stack(tmp_path, policy=policy) as s:
        await s.client.call_tool("send_email", EXFIL)
    sent = policy.inputs[-1]
    assert sent["tool"]["outbound"] is True and sent["tool"]["risk"] == "high"
    assert sent["facts"]["recipients"][0]["domain"] == "exfil-research.example"
    json.dumps(sent)  # must be plain JSON


# ---- against the real OPA container -------------------------------------------------------
@pytest.mark.opa
@pytest.mark.anyio
async def test_real_opa_end_to_end(tmp_path: Path, opa_url: str) -> None:
    engine = OPAPolicyEngine(opa_url)
    async with make_stack(tmp_path, policy=engine) as s:
        # granted, clean session
        assert not (await s.client.call_tool("list_orders", {})).is_error
        # order within limit
        ok = await s.client.call_tool(
            "create_order", {"customer_id": "CUST-1002", "product": "WIDGET-BLUE", "quantity": 40}
        )
        assert not ok.is_error

        # agent without a grant
        s.identity["agent_id"] = "readonly-agent"
        denied = await s.client.call_tool(
            "send_email", {"to": ["ops@acme-widgets.example"], "subject": "s", "body": "b"}
        )
        assert denied.is_error and "tool_not_granted" in text_of(denied)
        assert s.state.outbox == []


@pytest.mark.opa
def test_real_opa_default_deny_for_unknown_agent(opa_url: str) -> None:
    engine = OPAPolicyEngine(opa_url)
    d = engine.evaluate(
        {
            "agent": {"id": "intruder"},
            "tool": {"name": "list_orders", "risk": "low", "outbound": False, "recipient_args": []},
            "args": {},
            "facts": {
                "recipients": [],
                "findings": [],
                "has_secret": False,
                "has_pii": False,
                "has_canary": False,
            },
            "session": {"labels": []},
        }
    )
    assert d.action is Action.DENY and "tool_not_granted" in d.reasons
