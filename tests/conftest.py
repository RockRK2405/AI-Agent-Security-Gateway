"""Shared fixtures: an in-process stack of mock servers + gateway + MCP client."""

from __future__ import annotations

import shutil
import subprocess
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp import Client

from core.config import Features, GatewayConfig, load_config
from core.models import Action, Decision
from core.pipeline import Gateway
from core.repository import Repository
from gateway.proxy import GatewayProxy, Identity, Upstreams
from mock_servers.servers import (
    MockState,
    create_email_server,
    create_files_server,
    create_sales_server,
)

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "config" / "gateway.toml"
OPA_IMAGE = "openpolicyagent/opa:1.23.2"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class AllowAllPolicy:
    """Stand-in policy for tests that are not about policy."""

    def __init__(self) -> None:
        self.inputs: list[dict[str, Any]] = []

    def evaluate(self, policy_input: dict[str, Any]) -> Decision:
        self.inputs.append(policy_input)
        return Decision(action=Action.ALLOW, reasons=("test_allow_all",))


class FixedPolicy:
    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        self.inputs: list[dict[str, Any]] = []

    def evaluate(self, policy_input: dict[str, Any]) -> Decision:
        self.inputs.append(policy_input)
        return self.decision


def base_config(**overrides: Any) -> GatewayConfig:
    cfg = load_config(CONFIG_PATH)
    return cfg.model_copy(update=overrides)


@dataclass
class Stack:
    state: MockState
    gateway: Gateway
    proxy: GatewayProxy
    upstreams: Upstreams
    client: Client
    repo: Repository
    identity: dict[str, str] = field(default_factory=dict)


async def approve_all_pins(gateway: Gateway, upstreams: Upstreams) -> None:
    for server in upstreams.clients:
        gateway.visible_tools(await upstreams.definitions(server))
    for pin in gateway.repo.list_pins("pending"):
        gateway.repo.approve_pin(pin.tool, pin.hash)


@asynccontextmanager
async def make_stack(
    tmp_path: Path,
    *,
    policy: Any = None,
    config: GatewayConfig | None = None,
    poisoned: bool = False,
    approve_pins: bool = True,
    sleep: Any = None,
) -> AsyncIterator[Stack]:
    state = MockState()
    repo = Repository(tmp_path / "test.db")
    cfg = config or base_config()
    gateway = Gateway(cfg, repo, policy if policy is not None else AllowAllPolicy())
    identity = {"agent_id": "demo-agent", "session_id": "sess-1"}

    def resolve(_ctx: Any) -> Identity:
        return Identity(**identity)

    targets = {
        "email": create_email_server(state, poisoned=poisoned),
        "files": create_files_server(state),
        "sales": create_sales_server(state),
    }
    async with Upstreams(targets) as upstreams:
        kwargs: dict[str, Any] = {}
        if sleep is not None:
            kwargs["sleep"] = sleep
        proxy = GatewayProxy(gateway, upstreams, resolve, **kwargs)
        if approve_pins:
            await approve_all_pins(gateway, upstreams)
        async with Client(proxy.server) as client:
            yield Stack(state, gateway, proxy, upstreams, client, repo, identity)


def text_of(result: Any) -> str:
    return "\n".join(getattr(c, "text", "") for c in result.content)


# ---- OPA (docker) ---------------------------------------------------------------------
@pytest.fixture(scope="session")
def opa_url() -> Iterator[str]:
    """Start the pinned OPA image with our policies. Skips (with reason) without docker."""
    if shutil.which("docker") is None:
        pytest.skip("docker not available: OPA integration tests need it")
    name = f"agentwarden-test-opa-{int(time.time())}"
    try:
        subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--rm",
                "--name",
                name,
                "-p",
                "127.0.0.1::8181",
                "-v",
                f"{ROOT / 'policy'}:/policy:ro",
                OPA_IMAGE,
                "run",
                "--server",
                "--addr",
                "0.0.0.0:8181",
                "/policy",
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        pytest.skip(f"could not start OPA container: {exc}")
    try:
        port = (
            subprocess.run(
                ["docker", "port", name, "8181"], check=True, capture_output=True, text=True
            )
            .stdout.strip()
            .rsplit(":", 1)[1]
        )
        url = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                if httpx.get(url + "/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


FULL = Features()
