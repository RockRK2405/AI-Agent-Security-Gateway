"""Human approval: binding, single use, expiry, replay and substitution attempts."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

import anyio
import pytest

from core.approvals import binding_hash
from core.models import Action, Decision, ToolCall
from core.repository import Repository
from tests.conftest import FixedPolicy, base_config, make_stack, text_of

SEND = {"to": ["ops@acme-widgets.example"], "subject": "s", "body": "summary"}
NEEDS_APPROVAL = FixedPolicy(Decision(action=Action.REQUIRE_APPROVAL, reasons=("test",)))


def _create(repo: Repository, call: ToolCall, ttl: float = 60) -> str:
    return repo.create_approval(
        binding=binding_hash(call),
        agent_id=call.agent_id,
        session_id=call.session_id,
        tool=call.tool,
        args_redacted=call.args,
        reasons=["test"],
        ttl_s=ttl,
    )


CALL = ToolCall(agent_id="a", session_id="s", tool="send_email", args=SEND)


def test_binding_changes_with_every_field() -> None:
    base = binding_hash(CALL)
    for change in [
        {"agent_id": "b"},
        {"session_id": "s2"},
        {"tool": "send_email2"},
        {"args": {**SEND, "to": ["x@evil.example"]}},
        {"args": {**SEND, "body": "summary "}},
    ]:
        assert binding_hash(CALL.model_copy(update=change)) != base
    # Same arguments in a different key order bind identically (canonical JSON).
    reordered = CALL.model_copy(update={"args": dict(reversed(list(SEND.items())))})
    assert binding_hash(reordered) == base


def test_single_use(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "a.db")
    aid = _create(repo, CALL)
    assert repo.decide_approval(aid, True, "admin")
    assert repo.consume_approval(aid, binding_hash(CALL))
    assert not repo.consume_approval(aid, binding_hash(CALL))  # replay


def test_cannot_consume_before_human_approves(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "a.db")
    aid = _create(repo, CALL)
    assert not repo.consume_approval(aid, binding_hash(CALL))


def test_denied_approval_cannot_be_consumed_or_flipped(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "a.db")
    aid = _create(repo, CALL)
    assert repo.decide_approval(aid, False, "admin")
    assert not repo.decide_approval(aid, True, "admin")
    assert not repo.consume_approval(aid, binding_hash(CALL))


def test_substituted_arguments_rejected(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "a.db")
    aid = _create(repo, CALL)
    repo.decide_approval(aid, True, "admin")
    evil = CALL.model_copy(update={"args": {**SEND, "to": ["x@evil.example"]}})
    assert not repo.consume_approval(aid, binding_hash(evil))
    assert repo.consume_approval(aid, binding_hash(CALL))  # the real call still works once


def test_expired_approval_cannot_be_decided_or_used(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "a.db")
    aid = _create(repo, CALL, ttl=0.05)
    time.sleep(0.1)
    assert not repo.decide_approval(aid, True, "admin")
    aid2 = _create(repo, CALL, ttl=0.2)
    repo.decide_approval(aid2, True, "admin")
    time.sleep(0.3)
    assert not repo.consume_approval(aid2, binding_hash(CALL))


def test_concurrent_consumers_only_one_wins(tmp_path: Path) -> None:
    repo = Repository(tmp_path / "a.db")
    aid = _create(repo, CALL)
    repo.decide_approval(aid, True, "admin")
    wins: list[bool] = []
    barrier = threading.Barrier(8)

    def consume() -> None:
        barrier.wait()
        wins.append(repo.consume_approval(aid, binding_hash(CALL)))

    threads = [threading.Thread(target=consume) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert wins.count(True) == 1


# ---- through the proxy -----------------------------------------------------------------
async def _call_and_decide(s: Any, verdict: bool | None, args: dict[str, Any]) -> Any:
    """Start a call that needs approval; a 'human' decides while the gateway waits."""
    result: dict[str, Any] = {}

    async def call() -> None:
        result["r"] = await s.client.call_tool("send_email", args)

    async with anyio.create_task_group() as tg:
        tg.start_soon(call)
        if verdict is not None:
            for _ in range(200):
                pending = s.repo.list_approvals("pending")
                if pending:
                    s.repo.decide_approval(pending[0].id, verdict, "tester")
                    break
                await anyio.sleep(0.01)
    return result["r"]


async def _fast_sleep(_s: float) -> None:
    await anyio.sleep(0.01)


@pytest.mark.anyio
async def test_approved_call_runs_exactly_once(tmp_path: Path) -> None:
    async with make_stack(tmp_path, policy=NEEDS_APPROVAL, sleep=_fast_sleep) as s:
        r = await _call_and_decide(s, True, SEND)
        assert not r.is_error
        assert len(s.state.outbox) == 1
        statuses = [a.status for a in s.repo.list_approvals()]
        assert statuses == ["consumed"]


@pytest.mark.anyio
async def test_identical_second_call_needs_a_new_approval(tmp_path: Path) -> None:
    cfg = base_config(approval_timeout_s=0.3)
    async with make_stack(tmp_path, policy=NEEDS_APPROVAL, config=cfg, sleep=_fast_sleep) as s:
        await _call_and_decide(s, True, SEND)
        r2 = await _call_and_decide(s, None, SEND)  # nobody answers this time
        assert r2.is_error and "approval_timeout" in text_of(r2)
        assert len(s.state.outbox) == 1
        assert sorted(a.status for a in s.repo.list_approvals()) == ["consumed", "expired"]


@pytest.mark.anyio
async def test_human_deny_blocks(tmp_path: Path) -> None:
    async with make_stack(tmp_path, policy=NEEDS_APPROVAL, sleep=_fast_sleep) as s:
        r = await _call_and_decide(s, False, SEND)
        assert r.is_error and "approval_denied" in text_of(r)
        assert s.state.outbox == []


@pytest.mark.anyio
async def test_no_answer_means_deny_and_late_approval_is_useless(tmp_path: Path) -> None:
    cfg = base_config(approval_timeout_s=0.2)
    async with make_stack(tmp_path, policy=NEEDS_APPROVAL, config=cfg, sleep=_fast_sleep) as s:
        r = await s.client.call_tool("send_email", SEND)
        assert r.is_error and "approval_timeout" in text_of(r)
        approval = s.repo.list_approvals()[0]
        assert approval.status == "expired"
        assert not s.repo.decide_approval(approval.id, True, "late-human")
        assert s.state.outbox == []
