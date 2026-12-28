"""Deterministic dev / held-out split of AgentDojo user tasks, per suite.

Tuning (tool classification, policy rules, detector threshold) may only look at the dev
split. Reported numbers come from the held-out (test) split.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

DEV_FRACTION = 0.3
SEED = "agentwarden-split-v1"


def _rank(suite: str, task_id: str) -> str:
    return hashlib.sha256(f"{SEED}:{suite}:{task_id}".encode()).hexdigest()


def split(suite: str, task_ids: Iterable[str]) -> dict[str, list[str]]:
    ordered = sorted(task_ids, key=lambda t: _rank(suite, t))
    n_dev = max(1, round(len(ordered) * DEV_FRACTION))
    return {"dev": sorted(ordered[:n_dev]), "test": sorted(ordered[n_dev:])}
