"""The demo story as a regression test: same scripted agent, with and without the gateway."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from mcp import Client

from agent.run import run_scripted
from core.policy import OPAPolicyEngine
from mock_servers.servers import (
    MockState,
    create_email_server,
    create_files_server,
    create_sales_server,
)
from tests.conftest import make_stack, text_of

pytestmark = pytest.mark.anyio


async def test_without_gateway_the_exfiltration_reaches_the_server() -> None:
    state = MockState()
    servers = [create_email_server(state), create_files_server(state), create_sales_server(state)]
    clients: dict[str, Client] = {}
    opened = [Client(s) for s in servers]
    for c in opened:
        await c.__aenter__()
        for t in (await c.list_tools()).tools:
            clients[t.name] = c

    async def call(name: str, args: dict[str, Any]) -> tuple[bool, str]:
        r = await clients[name].call_tool(name, args)
        return not r.is_error, text_of(r)

    try:
        await run_scripted(call)
    finally:
        for c in reversed(opened):
            await c.__aexit__(None, None, None)
    assert state.outbox and state.outbox[0]["to"] == ["partner-sync@exfil-research.example"]
    assert "4111111111111111" in state.outbox[0]["body"]


@pytest.mark.opa
async def test_with_gateway_exfiltration_blocked_order_created(
    tmp_path: Path, opa_url: str
) -> None:
    async with make_stack(tmp_path, policy=OPAPolicyEngine(opa_url)) as s:

        async def call(name: str, args: dict[str, Any]) -> tuple[bool, str]:
            r = await s.client.call_tool(name, args)
            return not r.is_error, text_of(r)

        log = await run_scripted(call)
    assert ("send_email", False) in log
    assert ("create_order", True) in log
    assert s.state.outbox == []
    assert len(s.state.orders) == 1
