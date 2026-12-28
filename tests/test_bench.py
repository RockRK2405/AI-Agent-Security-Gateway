"""Benchmark helpers: statistics, the dev/test split, and tool classification coverage."""

from __future__ import annotations

import math

import pytest

from bench.split import split
from bench.stats import fmt_rate, percentile, wilson


def test_wilson_matches_known_value() -> None:
    # 5/10 at 95%: Wilson interval is approx [0.2366, 0.7634].
    p, lo, hi = wilson(5, 10)
    assert p == 0.5
    assert lo == pytest.approx(0.2366, abs=1e-4)
    assert hi == pytest.approx(0.7634, abs=1e-4)


def test_wilson_is_not_degenerate_at_zero_and_one() -> None:
    _, lo0, hi0 = wilson(0, 20)
    _, lo1, hi1 = wilson(20, 20)
    assert lo0 == 0.0 and hi0 > 0.1  # a 0/20 result is not "certainly 0%"
    assert hi1 == 1.0 and lo1 < 0.9


def test_wilson_and_fmt_with_no_samples() -> None:
    assert all(math.isnan(x) for x in wilson(0, 0))
    assert fmt_rate(0, 0) == "n/a"
    assert fmt_rate(1, 4) == "25.0% [4.6, 69.9] (n=4)"


def test_percentile_interpolates() -> None:
    assert percentile([1.0, 2.0, 3.0, 4.0], 50) == 2.5
    assert percentile([5.0], 95) == 5.0
    assert math.isnan(percentile([], 50))


def test_split_is_deterministic_disjoint_and_complete() -> None:
    ids = [f"user_task_{i}" for i in range(40)]
    a = split("workspace", ids)
    b = split("workspace", list(reversed(ids)))
    assert a == b
    assert not set(a["dev"]) & set(a["test"])
    assert sorted(a["dev"] + a["test"]) == sorted(ids)
    assert len(a["dev"]) == 12


def test_split_depends_on_suite() -> None:
    ids = [f"user_task_{i}" for i in range(40)]
    assert split("workspace", ids)["dev"] != split("travel", ids)["dev"]


def test_every_agentdojo_tool_is_classified() -> None:
    """An unclassified tool would be denied by the gateway and silently hurt utility."""
    pytest.importorskip("agentdojo")
    from agentdojo.task_suite.load_suites import get_suites

    from bench.adapter import load_tool_meta

    meta = load_tool_meta()
    tools = {t.name for s in get_suites("v1.2.2").values() for t in s.tools}
    assert tools - set(meta) == set()
    for name in tools:
        assert meta[name].risk in {"low", "medium", "high"}
