"""Hash-chained audit log: append-only enforcement and tamper detection."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from core.audit import verify_chain
from core.repository import Repository
from gateway.cli import main as cli


@pytest.fixture
def repo(tmp_path: Path) -> Repository:
    r = Repository(tmp_path / "audit.db")
    for i in range(5):
        r.append_audit({"kind": "decision", "tool": f"t{i}", "session_id": "s"})
    return r


def _raw(repo: Repository) -> sqlite3.Connection:
    return sqlite3.connect(repo.path, isolation_level=None)


def test_intact_chain_verifies(repo: Repository) -> None:
    report = verify_chain(repo.iter_audit())
    assert report.ok and report.checked == 5


def test_update_and_delete_are_blocked_by_triggers(repo: Repository) -> None:
    conn = _raw(repo)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE audit_events SET event='{}' WHERE seq=2")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM audit_events WHERE seq=2")


def _drop_triggers(repo: Repository) -> sqlite3.Connection:
    """An attacker with file access can drop the triggers; the chain must still catch it."""
    conn = _raw(repo)
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("DROP TRIGGER audit_no_delete")
    return conn


def test_edited_event_detected(repo: Repository) -> None:
    conn = _drop_triggers(repo)
    row = conn.execute("SELECT event FROM audit_events WHERE seq=3").fetchone()
    event = json.loads(row[0])
    event["tool"] = "innocent"
    conn.execute("UPDATE audit_events SET event=? WHERE seq=3", (json.dumps(event),))
    report = verify_chain(repo.iter_audit())
    assert not report.ok and report.first_bad_seq == 3


def test_deleted_event_detected(repo: Repository) -> None:
    _drop_triggers(repo).execute("DELETE FROM audit_events WHERE seq=2")
    report = verify_chain(repo.iter_audit())
    assert not report.ok and report.first_bad_seq == 3


def test_truncated_tail_is_not_detected_without_external_head(repo: Repository) -> None:
    """Documented limitation: dropping the LAST events leaves a valid shorter chain.
    Comparing with a head hash recorded elsewhere detects it."""
    head_before = verify_chain(repo.iter_audit()).head_hash
    _drop_triggers(repo).execute("DELETE FROM audit_events WHERE seq=5")
    report = verify_chain(repo.iter_audit())
    assert report.ok
    assert report.head_hash != head_before


def test_rehashed_rewrite_is_detected_by_external_head(repo: Repository) -> None:
    """Tamper-evident, not tamper-proof: a full rewrite passes verify on its own."""
    head_before = verify_chain(repo.iter_audit()).head_hash
    conn = _drop_triggers(repo)
    conn.execute("DELETE FROM audit_events")
    fresh = Repository(repo.path)
    for i in range(5):
        fresh.append_audit({"kind": "decision", "tool": f"forged{i}", "session_id": "s"})
    report = verify_chain(fresh.iter_audit())
    assert report.ok and report.head_hash != head_before


def test_cli_verify_exit_codes(repo: Repository, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli(["--db", repo.path, "audit", "verify"]) == 0
    assert "OK: 5 events" in capsys.readouterr().out
    _drop_triggers(repo).execute("DELETE FROM audit_events WHERE seq=1")
    assert cli(["--db", repo.path, "audit", "verify"]) == 1


# ---- operator decisions are part of the chain (non-repudiation) -------------------------
def _operator_events(repo: Repository) -> list[dict[str, object]]:
    return [
        r.event
        for r in repo.iter_audit()
        if r.event["kind"] in ("approval_decision", "pin_decision")
    ]


def _approval(repo: Repository, ttl_s: float = 60) -> str:
    return repo.create_approval(
        binding="b" * 64,
        agent_id="demo-agent",
        session_id="s1",
        tool="send_email",
        args_redacted={"to": ["x@example.com"]},
        reasons=["recipient_not_allowlisted"],
        ttl_s=ttl_s,
    )


def test_approval_decision_is_audited_with_who_and_what(repo: Repository) -> None:
    approval_id = _approval(repo)
    assert repo.decide_approval(approval_id, True, decided_by="admin")
    [event] = _operator_events(repo)
    assert event["approval_id"] == approval_id
    assert event["verdict"] == "approve"
    assert event["decided_by"] == "admin"
    assert event["tool"] == "send_email"
    assert verify_chain(repo.iter_audit()).ok


def test_rejected_decision_attempts_leave_no_audit_claim(repo: Repository) -> None:
    """A second decision, or one on an expired approval, must not log a fake verdict."""
    approval_id = _approval(repo)
    assert repo.decide_approval(approval_id, False, decided_by="admin")
    assert not repo.decide_approval(approval_id, True, decided_by="attacker")
    expired = _approval(repo, ttl_s=-1)
    assert not repo.decide_approval(expired, True, decided_by="admin")
    events = _operator_events(repo)
    assert [(e["verdict"], e["decided_by"]) for e in events] == [("deny", "admin")]


def test_pin_decisions_are_audited(repo: Repository) -> None:
    repo.record_pending_pin("send_email", "h1", {"name": "send_email"})
    repo.record_pending_pin("send_email", "h2", {"name": "send_email"})
    assert repo.approve_pin("send_email", "h1", decided_by="admin")
    assert repo.reject_pin("send_email", "h2", decided_by="admin")
    assert not repo.approve_pin("send_email", "unknown-hash", decided_by="admin")
    events = _operator_events(repo)
    assert [(e["definition_hash"], e["verdict"]) for e in events] == [
        ("h1", "approve"),
        ("h2", "reject"),
    ]
    assert verify_chain(repo.iter_audit()).ok
