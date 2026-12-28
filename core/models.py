"""Plain data models shared by every part of the gateway. No framework imports."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Action(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


Risk = Literal["low", "medium", "high"]
Trust = Literal["trusted", "untrusted"]


class ToolMeta(BaseModel):
    """Security metadata for one tool. Comes from our config, never from the tool server."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    server: str
    risk: Risk = "high"
    outbound: bool = False
    source_trust: Trust = "trusted"
    confidential: bool = False
    recipient_args: tuple[str, ...] = ()


class ToolCall(BaseModel):
    model_config = ConfigDict(frozen=True)

    agent_id: str
    session_id: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    """A sensitive value found by a scanner. Never holds the raw value."""

    model_config = ConfigDict(frozen=True)

    kind: str  # e.g. "aws_access_key", "card_number", "canary"
    category: Literal["secret", "pii", "canary"]
    path: str  # where in the arguments/result, e.g. "args.body"
    preview: str  # redacted preview, safe to log


class Detection(BaseModel):
    model_config = ConfigDict(frozen=True)

    score: float = 0.0
    reasons: tuple[str, ...] = ()
    flagged: bool = False


class Decision(BaseModel):
    model_config = ConfigDict(frozen=True)

    action: Action
    reasons: tuple[str, ...] = ()
    approval_id: str | None = None

    @classmethod
    def deny(cls, *reasons: str) -> Decision:
        return cls(action=Action.DENY, reasons=reasons)

    @classmethod
    def allow(cls, *reasons: str) -> Decision:
        return cls(action=Action.ALLOW, reasons=reasons)


class ToolOutput(BaseModel):
    """A tool result in framework-neutral form."""

    texts: list[str] = Field(default_factory=list)
    structured: Any = None
    is_error: bool = False


class PostResult(BaseModel):
    output: ToolOutput
    findings: list[Finding] = Field(default_factory=list)
    detection: Detection = Field(default_factory=Detection)
    withheld: bool = False
    new_labels: list[str] = Field(default_factory=list)
