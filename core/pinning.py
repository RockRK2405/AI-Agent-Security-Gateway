"""Tool pinning: a tool is usable only while its definition matches a human-approved hash."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from core.canonical import hash_value
from core.repository import Repository

# Fields that change what the model is told or what the tool accepts/returns.
PINNED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


class PinStatus(StrEnum):
    OK = "ok"
    NOT_PINNED = "tool_not_pinned"  # never approved
    DRIFTED = "tool_drifted"  # approved before, definition changed since


def pinned_view(definition: dict[str, Any]) -> dict[str, Any]:
    return {k: definition[k] for k in PINNED_FIELDS if definition.get(k) is not None}


def definition_hash(definition: dict[str, Any]) -> str:
    return hash_value(pinned_view(definition))


class PinRegistry:
    def __init__(self, repo: Repository) -> None:
        self.repo = repo

    def check(self, definition: dict[str, Any]) -> PinStatus:
        """Compare a live upstream definition against the approved pin.

        Unknown or changed definitions are recorded as pending so a human can review them.
        """
        name = definition["name"]
        digest = definition_hash(definition)
        approved = self.repo.approved_pin(name)
        if approved is not None and approved.hash == digest:
            return PinStatus.OK
        self.repo.record_pending_pin(name, digest, pinned_view(definition))
        return PinStatus.NOT_PINNED if approved is None else PinStatus.DRIFTED

    def approved_definition(self, name: str) -> dict[str, Any] | None:
        pin = self.repo.approved_pin(name)
        return pin.definition if pin else None
