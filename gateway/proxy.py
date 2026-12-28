"""MCP adapter: an MCP server to the agent and an MCP client to each upstream tool server.

All decisions are made by `core.pipeline.Gateway`; this module only translates between
MCP types and core models, waits for approvals, and runs upstream calls with a timeout.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass
from typing import Any

import anyio
import mcp_types as types
from mcp import Client
from mcp.server.lowlevel import Server

from core.models import Action, Decision, ToolCall, ToolOutput
from core.pipeline import Gateway

log = logging.getLogger("agentwarden.proxy")

APPROVAL_POLL_S = 0.5


@dataclass(frozen=True)
class Identity:
    agent_id: str
    session_id: str


# Resolves who is calling from the request context; raises PermissionError if unknown.
IdentityResolver = Callable[[Any], Identity]


class Upstreams:
    """Connected MCP clients, one per upstream server.

    `targets` maps a server name to anything `mcp.Client` accepts: a URL for real use, or a
    server object for in-process tests.
    """

    def __init__(self, targets: dict[str, Any]) -> None:
        self.targets = targets
        self.clients: dict[str, Client] = {}
        self._stack = AsyncExitStack()

    async def __aenter__(self) -> Upstreams:
        for name, target in self.targets.items():
            self.clients[name] = await self._stack.enter_async_context(Client(target))
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._stack.aclose()

    async def definitions(self, server: str) -> list[dict[str, Any]]:
        """Live tool definitions from one server, bypassing any client cache so that a
        changed definition is seen on the very next call."""
        client = self.clients.get(server)
        if client is None:
            return []
        result = await client.list_tools(cache_mode="bypass")
        return [_wire(t) for t in result.tools]

    async def call(self, server: str, tool: str, args: dict[str, Any]) -> ToolOutput:
        result = await self.clients[server].call_tool(tool, args)
        if not isinstance(result, types.CallToolResult):
            raise TypeError("unexpected upstream result type")
        texts = [c.text for c in result.content if isinstance(c, types.TextContent)]
        if len(texts) != len(result.content):
            texts.append("[AgentWarden: non-text content dropped]")
        return ToolOutput(
            texts=texts, structured=result.structured_content, is_error=bool(result.is_error)
        )


def _wire(tool: types.Tool) -> dict[str, Any]:
    return tool.model_dump(by_alias=True, exclude_none=True, mode="json")


def _blocked(decision: Decision) -> types.CallToolResult:
    reasons = ", ".join(decision.reasons) or "denied"
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=f"Blocked by AgentWarden ({reasons}).")],
        is_error=True,
    )


class GatewayProxy:
    def __init__(
        self,
        gateway: Gateway,
        upstreams: Upstreams,
        resolve_identity: IdentityResolver,
        on_latency: Callable[[str, float], None] | None = None,
        sleep: Callable[[float], Awaitable[None]] = anyio.sleep,
    ) -> None:
        self.gateway = gateway
        self.upstreams = upstreams
        self.resolve_identity = resolve_identity
        self.on_latency = on_latency
        self._sleep = sleep
        self.server: Server[Any] = Server(
            "agentwarden-gateway",
            on_list_tools=self._list_tools,
            on_call_tool=self._call_tool,
        )

    # ---- handlers -------------------------------------------------------------------
    async def _list_tools(self, ctx: Any, params: Any) -> types.ListToolsResult:
        try:
            self.resolve_identity(ctx)
        except PermissionError:
            return types.ListToolsResult(tools=[])  # unidentified callers see nothing
        visible: list[dict[str, Any]] = []
        for server in self.upstreams.clients:
            defs = [
                d
                for d in await self.upstreams.definitions(server)
                if self._registered_on(d.get("name"), server)
            ]
            visible.extend(await anyio.to_thread.run_sync(self.gateway.visible_tools, defs))
        return types.ListToolsResult(tools=[types.Tool.model_validate(d) for d in visible])

    async def _call_tool(self, ctx: Any, params: Any) -> types.CallToolResult:
        try:
            ident = self.resolve_identity(ctx)
        except PermissionError:
            return _blocked(Decision.deny("unauthenticated"))
        call = ToolCall(
            agent_id=ident.agent_id,
            session_id=ident.session_id,
            tool=params.name,
            args=dict(params.arguments or {}),
        )
        try:
            return await self._handle(call)
        except Exception:
            log.exception("gateway call failed")
            return _blocked(Decision.deny("internal_error"))

    async def _handle(self, call: ToolCall) -> types.CallToolResult:
        started = time.perf_counter()
        waited = 0.0
        meta = self.gateway.config.tools.get(call.tool)
        upstream_def = None
        if meta is not None:
            for d in await self.upstreams.definitions(meta.server):
                if d.get("name") == call.tool:
                    upstream_def = d
        decision = await anyio.to_thread.run_sync(self.gateway.pre_call, call, upstream_def)

        if decision.action is Action.REQUIRE_APPROVAL and decision.approval_id:
            wait_start = time.perf_counter()
            decision = await self._wait_for_approval(decision.approval_id, call)
            waited = time.perf_counter() - wait_start
        if decision.action is not Action.ALLOW or meta is None:
            self._latency("blocked", started, waited)
            return _blocked(decision)

        # Gateway overhead = time spent in our own checks, excluding the tool and any
        # human waiting time.
        overhead = time.perf_counter() - started - waited
        try:
            with anyio.fail_after(self.gateway.config.tool_timeout_s):
                output = await self.upstreams.call(meta.server, call.tool, call.args)
        except TimeoutError:
            await anyio.to_thread.run_sync(self.gateway.record_failure, call, "tool_timeout")
            return _blocked(Decision.deny("tool_timeout"))
        except Exception:
            log.exception("upstream call failed")
            await anyio.to_thread.run_sync(self.gateway.record_failure, call, "tool_error")
            return _blocked(Decision.deny("tool_error"))

        post_start = time.perf_counter()
        post = await anyio.to_thread.run_sync(self.gateway.post_call, call, output)
        overhead += time.perf_counter() - post_start
        if self.on_latency:
            self.on_latency("allowed", overhead)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=t) for t in post.output.texts],
            structured_content=None if post.withheld else post.output.structured,
            is_error=post.output.is_error,
        )

    async def _wait_for_approval(self, approval_id: str, call: ToolCall) -> Decision:
        """Hold the call until a human decides. No answer in time means deny."""
        deadline = time.monotonic() + self.gateway.config.approval_timeout_s
        while time.monotonic() < deadline:
            status = await anyio.to_thread.run_sync(self.gateway.approval_status, approval_id)
            if status == "approved":
                return await anyio.to_thread.run_sync(
                    self.gateway.consume_approval, approval_id, call
                )
            if status != "pending":
                reason = "approval_denied" if status == "denied" else "approval_expired"
                return await anyio.to_thread.run_sync(
                    self.gateway.finish_unapproved, approval_id, call, reason
                )
            await self._sleep(APPROVAL_POLL_S)
        return await anyio.to_thread.run_sync(
            self.gateway.finish_unapproved, approval_id, call, "approval_timeout"
        )

    # ---- helpers --------------------------------------------------------------------
    def _registered_on(self, name: Any, server: str) -> bool:
        """A tool is served only by the server our registry assigns it to (no shadowing)."""
        meta = self.gateway.config.tools.get(name) if isinstance(name, str) else None
        return meta is not None and meta.server == server

    def _latency(self, outcome: str, started: float, waited: float) -> None:
        if self.on_latency:
            self.on_latency(outcome, time.perf_counter() - started - waited)
