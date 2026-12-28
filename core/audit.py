"""Hash-chained audit log helpers.

Each event stores `hash = sha256(prev_hash + canonical_json(event))`. Changing,
removing or reordering any stored event breaks every later link, which `verify_chain`
detects. This is tamper-EVIDENT, not tamper-proof: someone who can write the database
file can recompute the whole chain. Publishing the head hash elsewhere narrows that gap.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Protocol

from core.canonical import canonical_json, sha256_hex

GENESIS_HASH = "0" * 64


def chain_hash(prev_hash: str, event: dict[str, Any]) -> str:
    return sha256_hex(prev_hash + canonical_json(event))


class _Row(Protocol):
    @property
    def seq(self) -> int: ...
    @property
    def prev_hash(self) -> str: ...
    @property
    def hash(self) -> str: ...
    @property
    def event(self) -> dict[str, Any]: ...


@dataclass(frozen=True)
class VerifyReport:
    ok: bool
    checked: int
    first_bad_seq: int | None = None
    problem: str | None = None
    head_hash: str = GENESIS_HASH


def verify_chain(rows: Iterable[_Row]) -> VerifyReport:
    prev = GENESIS_HASH
    expected_seq = 1
    checked = 0
    for row in rows:
        if row.seq != expected_seq:
            return VerifyReport(False, checked, row.seq, f"gap: expected seq {expected_seq}", prev)
        if row.event.get("seq") != row.seq:
            return VerifyReport(False, checked, row.seq, "seq inside event does not match", prev)
        if row.prev_hash != prev:
            return VerifyReport(False, checked, row.seq, "prev_hash does not link", prev)
        if chain_hash(prev, row.event) != row.hash:
            return VerifyReport(False, checked, row.seq, "event content does not match hash", prev)
        prev = row.hash
        expected_seq += 1
        checked += 1
    return VerifyReport(True, checked, head_hash=prev)
