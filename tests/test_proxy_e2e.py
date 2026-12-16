"""Phase 1: the gateway transparently proxies MCP calls and writes audit events."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.audit import verify_chain
from tests.conftest import make_stack, text_of

pytestmark = pytest.mark.anyio


async def test_lists_only_registered_pinned_tools(tmp_path: Path) -> None:
    async with make_stack(tmp_path) as s:
        tools = await s.client.list_tools()
        names = sorted(t.name for t in tools.tools)
    assert names == sorted(
        [
            "list_inbox",
            "read_email",
            "send_email",
            "list_files",
            "read_file",
            "create_order",
            "list_orders",
        ]
    )


async def test_read_call_is_proxied(tmp_path: Path) -> None:
    async with make_stack(tmp_path) as s:
        result = await s.client.call_tool("read_email", {"message_id": "msg-002"})
    assert not result.is_error
    assert "Warehouse closed" in text_of(result)


async def test_write_call_reaches_upstream(tmp_path: Path) -> None:
    async with make_stack(tmp_path) as s:
        result = await s.client.call_tool(
            "create_order", {"customer_id": "CUST-1002", "product": "WIDGET-BLUE", "quantity": 40}
        )
        assert not result.is_error
        assert s.state.orders[0]["quantity"] == 40


async def test_upstream_error_is_passed_through_as_error(tmp_path: Path) -> None:
    async with make_stack(tmp_path) as s:
        result = await s.client.call_tool("read_email", {"message_id": "does-not-exist"})
    assert result.is_error


async def test_unknown_tool_is_denied(tmp_path: Path) -> None:
    async with make_stack(tmp_path) as s:
        result = await s.client.call_tool("delete_everything", {})
    assert result.is_error
    assert "unknown_tool" in text_of(result)


async def test_every_call_is_audited_and_chain_verifies(tmp_path: Path) -> None:
    async with make_stack(tmp_path) as s:
        await s.client.call_tool("list_inbox", {})
        await s.client.call_tool("delete_everything", {})
        all_rows = list(s.repo.iter_audit())
    # Setup approved the pins: those operator decisions are in the chain first.
    assert {r.event["kind"] for r in all_rows[:1]} == {"pin_decision"}
    rows = [r for r in all_rows if r.event["kind"] != "pin_decision"]
    kinds = [r.event["kind"] for r in rows]
    assert kinds == ["decision", "result", "decision"]
    assert rows[0].event["decision"]["action"] == "allow"
    assert rows[2].event["decision"]["action"] == "deny"
    assert verify_chain(all_rows).ok
