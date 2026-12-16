"""Agent identity over real streamable HTTP: tokens, session header, bypass attempts."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import httpx
import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from core.identity import AgentAuthenticator, hash_token
from core.pinning import definition_hash, pinned_view
from core.repository import Repository
from gateway.app import build_app
from gateway.proxy import Upstreams
from mock_servers.servers import (
    MockState,
    create_email_server,
    create_files_server,
    create_sales_server,
)
from tests.conftest import AllowAllPolicy, base_config

TOKEN = "demo-agent-token-not-a-secret-change-me"


def test_authenticator_accepts_only_exact_token() -> None:
    auth = AgentAuthenticator({"a": hash_token("secret-a"), "b": hash_token("secret-b")})
    assert auth.authenticate("secret-a") == "a"
    assert auth.authenticate("secret-b") == "b"
    for bad in [None, "", "secret-a ", "SECRET-A", hash_token("secret-a"), "secret-"]:
        assert auth.authenticate(bad) is None


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def gateway_url(tmp_path: Path) -> Iterator[str]:
    state = MockState()
    targets: dict[str, Any] = {
        "email": create_email_server(state),
        "files": create_files_server(state),
        "sales": create_sales_server(state),
    }
    db = tmp_path / "gw.db"
    # Approve pins up front, as an operator would with `pins approve-pending`.
    repo = Repository(db)

    async def collect() -> None:
        async with Upstreams(targets) as ups:
            for server in ups.clients:
                for d in await ups.definitions(server):
                    repo.record_pending_pin(d["name"], definition_hash(d), pinned_view(d))
                    repo.approve_pin(d["name"], definition_hash(d))

    anyio.run(collect)
    port = _free_port()
    app = build_app(
        base_config(), str(db), ["127.0.0.1:*"], targets=targets, policy=AllowAllPolicy()
    )
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(url + "/health", timeout=0.5).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    yield url + "/mcp"
    server.should_exit = True
    thread.join(timeout=5)


async def _call(url: str, headers: dict[str, str]) -> tuple[list[str], str]:
    http = httpx2.AsyncClient(headers=headers)
    async with Client(streamable_http_client(url, http_client=http)) as client:
        tools = [t.name for t in (await client.list_tools()).tools]
        result = await client.call_tool("list_orders", {})
        return tools, "\n".join(getattr(c, "text", "") for c in result.content)


def test_valid_token_and_session_works(gateway_url: str) -> None:
    tools, text = anyio.run(
        _call,
        gateway_url,
        {"Authorization": f"Bearer {TOKEN}", "X-AgentWarden-Session": "s1"},
    )
    assert "send_email" in tools
    assert "Blocked" not in text


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer wrong-token"},
        {"Authorization": TOKEN},  # missing "Bearer " scheme
        {"Authorization": f"Basic {TOKEN}"},
        {"Authorization": f"Bearer {hash_token(TOKEN)}"},  # the stored hash is not a token
    ],
)
def test_bad_credentials_rejected_at_http_layer(gateway_url: str, headers: dict[str, str]) -> None:
    resp = httpx.post(
        gateway_url, headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )
    assert resp.status_code == 401


@pytest.mark.parametrize("session", [None, "", "../../etc", "a" * 200, "x y"])
def test_missing_or_invalid_session_header_is_refused(
    gateway_url: str, session: str | None
) -> None:
    headers = {"Authorization": f"Bearer {TOKEN}"}
    if session is not None:
        headers["X-AgentWarden-Session"] = session
    tools, text = anyio.run(_call, gateway_url, headers)
    assert tools == []
    assert "unauthenticated" in text
