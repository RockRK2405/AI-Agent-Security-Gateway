"""Gateway configuration, loaded from TOML (stdlib tomllib)."""

from __future__ import annotations

import tomllib
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from core.models import ToolMeta


class Features(BaseModel):
    """Which controls are switched on. The benchmark uses this to build configs A-D."""

    model_config = ConfigDict(frozen=True)

    pinning: bool = True
    schema_validation: bool = True
    leak_scan: bool = True
    detector: bool = True
    policy: bool = True
    taint: bool = True
    # What to do with a result the detector flags: "withhold" replaces it with a notice,
    # "flag" passes it through with a warning and taints the session.
    detector_action: str = "flag"


class GatewayConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # agent id -> sha256 hex of its bearer token
    agents: dict[str, str] = Field(default_factory=dict)
    # upstream server name -> MCP URL
    servers: dict[str, str] = Field(default_factory=dict)
    tools: dict[str, ToolMeta] = Field(default_factory=dict)
    canaries: list[str] = Field(default_factory=list)
    opa_url: str = "http://localhost:8181"
    opa_timeout_s: float = 2.0
    tool_timeout_s: float = 30.0
    approval_timeout_s: float = 120.0
    approval_ttl_s: float = 300.0
    detector_threshold: float = 0.5
    features: Features = Field(default_factory=Features)


def load_config(path: str | Path) -> GatewayConfig:
    with open(path, "rb") as fh:
        raw = tomllib.load(fh)
    tools = {
        name: ToolMeta(name=name, **{k: v for k, v in meta.items()})
        for name, meta in raw.pop("tools", {}).items()
    }
    return GatewayConfig(tools=tools, **raw)
