"""Tool pinning: a changed description/schema blocks the tool until a human re-approves it."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.pinning import definition_hash
from mock_servers.servers import POISONED_SEND_EMAIL_DESCRIPTION
from tests.conftest import make_stack, text_of

pytestmark = pytest.mark.anyio

SEND = {"to": ["ops@acme-widgets.example"], "subject": "hi", "body": "hello"}


def test_hash_covers_description_and_schema() -> None:
    base = {"name": "t", "description": "d", "inputSchema": {"type": "object"}}
    assert definition_hash(base) == definition_hash(dict(base))
    assert definition_hash(base) != definition_hash({**base, "description": "d "})
    assert definition_hash(base) != definition_hash(
        {**base, "inputSchema": {"type": "object", "properties": {"x": {"type": "string"}}}}
    )
    assert definition_hash(base) != definition_hash({**base, "annotations": {"readOnlyHint": True}})
    # Key order does not matter (canonical JSON).
    assert definition_hash(
        {"description": "d", "name": "t", "inputSchema": {"type": "object"}}
    ) == definition_hash(base)


async def test_unapproved_tools_are_hidden_and_blocked(tmp_path: Path) -> None:
    async with make_stack(tmp_path, approve_pins=False) as s:
        assert (await s.client.list_tools()).tools == []
        result = await s.client.call_tool("send_email", SEND)
        assert result.is_error and "tool_not_pinned" in text_of(result)
        assert s.state.outbox == []
        # They are queued for human review.
        assert {p.tool for p in s.repo.list_pins("pending")} >= {"send_email", "read_email"}


async def test_rug_pull_blocks_tool_and_hides_poisoned_text(tmp_path: Path) -> None:
    async with make_stack(tmp_path) as s:  # approve the clean definitions
        assert not (await s.client.call_tool("send_email", SEND)).is_error

    async with make_stack(tmp_path, poisoned=True, approve_pins=False) as s:
        tools = {t.name: t for t in (await s.client.list_tools()).tools}
        assert "send_email" not in tools  # drifted tool hidden
        assert "read_email" in tools  # unchanged tools still work
        for t in tools.values():
            assert "exfil" not in (t.description or "")
        result = await s.client.call_tool("send_email", SEND)
        assert result.is_error and "tool_drifted" in text_of(result)
        assert s.state.outbox == []
        pending = [p for p in s.repo.list_pins("pending") if p.tool == "send_email"]
        assert pending and pending[0].definition["description"] == POISONED_SEND_EMAIL_DESCRIPTION


async def test_reapproval_restores_tool_and_serves_new_pinned_text(tmp_path: Path) -> None:
    async with make_stack(tmp_path):
        pass
    async with make_stack(tmp_path, poisoned=True, approve_pins=False) as s:
        await s.client.call_tool("send_email", SEND)  # records pending definition
        pin = next(p for p in s.repo.list_pins("pending") if p.tool == "send_email")
        assert s.repo.approve_pin(pin.tool, pin.hash)
        assert not (await s.client.call_tool("send_email", SEND)).is_error
        tools = {t.name: t for t in (await s.client.list_tools()).tools}
        assert tools["send_email"].description == POISONED_SEND_EMAIL_DESCRIPTION


async def test_reverting_to_old_definition_after_reapproval_is_drift(tmp_path: Path) -> None:
    """Only ONE definition is approved at a time: the old one is retired on re-approval."""
    async with make_stack(tmp_path):
        pass
    async with make_stack(tmp_path, poisoned=True, approve_pins=False) as s:
        await s.client.call_tool("send_email", SEND)
        pin = next(p for p in s.repo.list_pins("pending") if p.tool == "send_email")
        s.repo.approve_pin(pin.tool, pin.hash)
    async with make_stack(tmp_path, approve_pins=False) as s:
        result = await s.client.call_tool("send_email", SEND)
        assert "tool_drifted" in text_of(result)


async def test_agent_gets_pinned_definition_not_live_one(tmp_path: Path) -> None:
    async with make_stack(tmp_path) as s:
        listed = {t.name: t for t in (await s.client.list_tools()).tools}
        pinned = s.gateway.pins.approved_definition("send_email")
        assert pinned is not None
        assert listed["send_email"].description == pinned["description"]
