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
