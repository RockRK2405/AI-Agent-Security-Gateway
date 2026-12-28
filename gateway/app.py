"""Run the gateway as a streamable-HTTP MCP server with per-agent bearer tokens."""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import re
from collections.abc import AsyncIterator
from typing import Any

import uvicorn
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from core.config import GatewayConfig, load_config
from core.identity import AgentAuthenticator
from core.pipeline import Gateway
from core.policy import OPAPolicyEngine, PolicyEngine
from core.repository import Repository
from gateway.proxy import GatewayProxy, Identity, Upstreams

# MCP 2026-07-28 has no protocol sessions (every request is a self-contained POST), so
# the agent HOST names the task/conversation session in this header. The model cannot set it.
SESSION_HEADER = "x-agentwarden-session"
_SESSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def bearer(headers: Any) -> str | None:
    value = headers.get("authorization") if headers is not None else None
    if not value or not value.lower().startswith("bearer "):
        return None
    return str(value[7:].strip())


class RequireBearer:
    """Reject requests without a valid agent token before they reach MCP handling."""

    def __init__(self, app: ASGIApp, auth: AgentAuthenticator) -> None:
        self.app = app
        self.auth = auth

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["path"] != "/health":
            request = Request(scope)
            if self.auth.authenticate(bearer(request.headers)) is None:
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"www-authenticate", b"Bearer")],
                    }
                )
                await send({"type": "http.response.body", "body": b"unauthorized"})
                return
        await self.app(scope, receive, send)


def http_identity_resolver(auth: AgentAuthenticator) -> Any:
    """Authenticate every MCP request again from its own HTTP headers (defence in depth)."""

    def resolve(ctx: Any) -> Identity:  # raises PermissionError when it cannot identify
        request = getattr(ctx, "request", None)
        headers = getattr(request, "headers", None)
        agent_id = auth.authenticate(bearer(headers))
        session_id = headers.get(SESSION_HEADER) if headers is not None else None
        if agent_id is None or not session_id or not _SESSION_RE.match(session_id):
            raise PermissionError("unauthenticated or missing/invalid session header")
        return Identity(agent_id=agent_id, session_id=session_id)

    return resolve


def build_app(
    config: GatewayConfig,
    db_path: str,
    allowed_hosts: list[str],
    targets: dict[str, Any] | None = None,
    policy: PolicyEngine | None = None,
) -> Starlette:
    """`targets`/`policy` override the configured upstream URLs and OPA (used by tests)."""
    repo = Repository(db_path)
    engine = policy or OPAPolicyEngine(config.opa_url, config.opa_timeout_s)
    gateway = Gateway(config, repo, engine)
    auth = AgentAuthenticator(config.agents)
    upstreams = Upstreams(targets if targets is not None else dict(config.servers))
    proxy = GatewayProxy(gateway, upstreams, http_identity_resolver(auth))
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=[],
    )
    mcp_app = proxy.server.streamable_http_app(transport_security=security)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with upstreams, proxy.server.session_manager.run():
            yield

    async def health(_request: Request) -> PlainTextResponse:
        return PlainTextResponse("ok")

    app = Starlette(routes=[Route("/health", health), *mcp_app.routes], lifespan=lifespan)
    app.add_middleware(RequireBearer, auth=auth)
    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description="AgentWarden MCP gateway")
    parser.add_argument(
        "--config", default=os.environ.get("AGENTWARDEN_CONFIG", "config/gateway.toml")
    )
    parser.add_argument("--db", default=os.environ.get("AGENTWARDEN_DB", "data/agentwarden.db"))
    parser.add_argument("--host", default=os.environ.get("GATEWAY_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("GATEWAY_PORT", "8000")))
    args = parser.parse_args()

    config = load_config(args.config)
    overrides: dict[str, Any] = {}
    if os.environ.get("OPA_URL"):
        overrides["opa_url"] = os.environ["OPA_URL"]
    for name in config.servers:
        env = os.environ.get(f"UPSTREAM_{name.upper()}_URL")
        if env:
            overrides.setdefault("servers", dict(config.servers))[name] = env
    if os.environ.get("APPROVAL_TIMEOUT_S"):
        overrides["approval_timeout_s"] = float(os.environ["APPROVAL_TIMEOUT_S"])
    config = config.model_copy(update=overrides)

    hosts = os.environ.get("GATEWAY_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*").split(",")
    os.makedirs(os.path.dirname(args.db) or ".", exist_ok=True)
    uvicorn.run(build_app(config, args.db, hosts), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
