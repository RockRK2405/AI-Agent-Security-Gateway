"""SQLite persistence behind a small repository class.

One short-lived connection per operation: simple, thread-safe, and works across the
gateway and dashboard processes sharing one database file (WAL mode). Writes that
must be atomic use `BEGIN IMMEDIATE`, which takes the write lock up front.
"""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.audit import GENESIS_HASH, chain_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    labels TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL,
    PRIMARY KEY (agent_id, session_id)
);
CREATE TABLE IF NOT EXISTS pins (
    tool TEXT NOT NULL,
    hash TEXT NOT NULL,
    definition TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
    created_at REAL NOT NULL,
    decided_at REAL,
    PRIMARY KEY (tool, hash)
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    binding TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_redacted TEXT NOT NULL,
    reasons TEXT NOT NULL,
    status TEXT NOT NULL
        CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'consumed')),
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    decided_by TEXT,
    decided_at REAL
);
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL,
    event TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


@dataclass(frozen=True)
class Pin:
    tool: str
    hash: str
    definition: dict[str, Any]
    status: str
    created_at: float


@dataclass(frozen=True)
class Approval:
    id: str
    binding: str
    agent_id: str
    session_id: str
    tool: str
    args_redacted: dict[str, Any]
    reasons: list[str]
    status: str
    created_at: float
    expires_at: float
    decided_by: str | None


@dataclass(frozen=True)
class AuditRow:
    seq: int
    ts: float
    prev_hash: str
    hash: str
    event: dict[str, Any]


class Repository:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        """A write transaction that holds the database write lock from the start."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

    # ---- sessions -------------------------------------------------------------------
    def get_labels(self, agent_id: str, session_id: str) -> set[str]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT labels FROM sessions WHERE agent_id=? AND session_id=?",
                (agent_id, session_id),
            ).fetchone()
        return set(json.loads(row["labels"])) if row else set()

    def add_labels(self, agent_id: str, session_id: str, labels: set[str]) -> set[str]:
        """Add sticky labels to a session (creating it if needed). Returns the full set."""
        with self._write() as conn:
            row = conn.execute(
                "SELECT labels FROM sessions WHERE agent_id=? AND session_id=?",
                (agent_id, session_id),
            ).fetchone()
            current = set(json.loads(row["labels"])) if row else set()
            merged = current | labels
            conn.execute(
                "INSERT INTO sessions(agent_id, session_id, labels, created_at) VALUES (?,?,?,?) "
                "ON CONFLICT(agent_id, session_id) DO UPDATE SET labels=excluded.labels",
                (agent_id, session_id, json.dumps(sorted(merged)), time.time()),
            )
        return merged

    def list_sessions(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            {
                "agent_id": r["agent_id"],
                "session_id": r["session_id"],
                "labels": json.loads(r["labels"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # ---- tool pins ------------------------------------------------------------------
    def approved_pin(self, tool: str) -> Pin | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM pins WHERE tool=? AND status='approved' "
                "ORDER BY decided_at DESC LIMIT 1",
                (tool,),
            ).fetchone()
        return _pin(row) if row else None

    def record_pending_pin(self, tool: str, hash_: str, definition: dict[str, Any]) -> None:
        with self._write() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO pins(tool, hash, definition, status, created_at) "
                "VALUES (?,?,?,'pending',?)",
                (tool, hash_, json.dumps(definition), time.time()),
            )

    def approve_pin(self, tool: str, hash_: str, decided_by: str = "cli") -> bool:
        """Approve one exact definition. Any previously approved definition is retired."""
        with self._write() as conn:
            exists = conn.execute(
                "SELECT 1 FROM pins WHERE tool=? AND hash=?", (tool, hash_)
            ).fetchone()
            if not exists:
                return False
            now = time.time()
            conn.execute(
                "UPDATE pins SET status='rejected', decided_at=? "
                "WHERE tool=? AND status='approved' AND hash<>?",
                (now, tool, hash_),
            )
            conn.execute(
                "UPDATE pins SET status='approved', decided_at=? WHERE tool=? AND hash=?",
                (now, tool, hash_),
            )
            self._audit_in(conn, _pin_event(tool, hash_, "approve", decided_by))
        return True

    def reject_pin(self, tool: str, hash_: str, decided_by: str = "cli") -> bool:
        with self._write() as conn:
            cur = conn.execute(
                "UPDATE pins SET status='rejected', decided_at=? "
                "WHERE tool=? AND hash=? AND status='pending'",
                (time.time(), tool, hash_),
            )
            if cur.rowcount == 1:
                self._audit_in(conn, _pin_event(tool, hash_, "reject", decided_by))
        return cur.rowcount == 1

    def list_pins(self, status: str | None = None) -> list[Pin]:
        query = "SELECT * FROM pins"
        params: tuple[Any, ...] = ()
        if status:
            query += " WHERE status=?"
            params = (status,)
        with self._connect() as conn:
            rows = conn.execute(query + " ORDER BY tool, created_at", params).fetchall()
        return [_pin(r) for r in rows]

    # ---- approvals ------------------------------------------------------------------
    def create_approval(
        self,
        *,
        binding: str,
        agent_id: str,
        session_id: str,
        tool: str,
        args_redacted: dict[str, Any],
        reasons: list[str],
        ttl_s: float,
    ) -> str:
        approval_id = uuid.uuid4().hex
        now = time.time()
        with self._write() as conn:
            conn.execute(
                "INSERT INTO approvals(id, binding, agent_id, session_id, tool, args_redacted, "
                "reasons, status, created_at, expires_at) VALUES (?,?,?,?,?,?,?,'pending',?,?)",
                (
                    approval_id,
                    binding,
                    agent_id,
                    session_id,
                    tool,
                    json.dumps(args_redacted),
                    json.dumps(reasons),
                    now,
                    now + ttl_s,
                ),
            )
        return approval_id

    def get_approval(self, approval_id: str) -> Approval | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return _approval(row) if row else None

    def decide_approval(self, approval_id: str, approve: bool, decided_by: str) -> bool:
        """Human decision. Only a pending, unexpired approval can be decided."""
        now = time.time()
        with self._write() as conn:
            cur = conn.execute(
                "UPDATE approvals SET status=?, decided_by=?, decided_at=? "
                "WHERE id=? AND status='pending' AND expires_at>?",
                ("approved" if approve else "denied", decided_by, now, approval_id, now),
            )
            if cur.rowcount == 1:
                row = conn.execute(
                    "SELECT agent_id, session_id, tool, binding FROM approvals WHERE id=?",
                    (approval_id,),
                ).fetchone()
                # Operator decisions go into the same hash chain, in the same transaction.
                self._audit_in(
                    conn,
                    {
                        "kind": "approval_decision",
                        "approval_id": approval_id,
                        "agent_id": row["agent_id"],
                        "session_id": row["session_id"],
                        "tool": row["tool"],
                        "args_hash": row["binding"],
                        "verdict": "approve" if approve else "deny",
                        "decided_by": decided_by,
                    },
                )
        return cur.rowcount == 1

    def consume_approval(self, approval_id: str, binding: str) -> bool:
        """Single use: approved -> consumed, only for the exact binding, only once."""
        now = time.time()
        with self._write() as conn:
            cur = conn.execute(
                "UPDATE approvals SET status='consumed' "
                "WHERE id=? AND binding=? AND status='approved' AND expires_at>?",
                (approval_id, binding, now),
            )
        return cur.rowcount == 1

    def expire_approval(self, approval_id: str) -> bool:
        with self._write() as conn:
            cur = conn.execute(
                "UPDATE approvals SET status='expired' WHERE id=? AND status IN "
                "('pending', 'approved')",
                (approval_id,),
            )
        return cur.rowcount == 1

    def list_approvals(self, status: str | None = None, limit: int = 100) -> list[Approval]:
        query = "SELECT * FROM approvals"
        params: tuple[Any, ...] = ()
        if status:
            query += " WHERE status=?"
            params = (status,)
        with self._connect() as conn:
            rows = conn.execute(
                query + " ORDER BY created_at DESC LIMIT ?", (*params, limit)
            ).fetchall()
        return [_approval(r) for r in rows]

    # ---- audit ----------------------------------------------------------------------
    def append_audit(self, event: dict[str, Any]) -> AuditRow:
        """Append one event to the hash chain. Serialised by the write lock."""
        with self._write() as conn:
            return self._audit_in(conn, event)

    @staticmethod
    def _audit_in(conn: sqlite3.Connection, event: dict[str, Any]) -> AuditRow:
        """Append inside an open write transaction (BEGIN IMMEDIATE holds the lock)."""
        ts = time.time()
        last = conn.execute(
            "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev = last["hash"] if last else GENESIS_HASH
        seq = (last["seq"] + 1) if last else 1
        record = {"seq": seq, "ts": ts, **event}
        digest = chain_hash(prev, record)
        conn.execute(
            "INSERT INTO audit_events(seq, ts, prev_hash, hash, event) VALUES (?,?,?,?,?)",
            (seq, ts, prev, digest, json.dumps(record)),
        )
        return AuditRow(seq=seq, ts=ts, prev_hash=prev, hash=digest, event=record)

    def iter_audit(self, after_seq: int = 0) -> Iterator[AuditRow]:
        with self._connect() as conn:
            for r in conn.execute(
                "SELECT * FROM audit_events WHERE seq>? ORDER BY seq", (after_seq,)
            ):
                yield AuditRow(
                    seq=r["seq"],
                    ts=r["ts"],
                    prev_hash=r["prev_hash"],
                    hash=r["hash"],
                    event=json.loads(r["event"]),
                )

    def recent_audit(self, limit: int = 50, session_id: str | None = None) -> list[AuditRow]:
        query = "SELECT * FROM audit_events"
        params: tuple[Any, ...] = ()
        if session_id:
            query += " WHERE json_extract(event, '$.session_id') = ?"
            params = (session_id,)
        with self._connect() as conn:
            rows = conn.execute(query + " ORDER BY seq DESC LIMIT ?", (*params, limit)).fetchall()
        return [
            AuditRow(
                seq=r["seq"],
                ts=r["ts"],
                prev_hash=r["prev_hash"],
                hash=r["hash"],
                event=json.loads(r["event"]),
            )
            for r in rows
        ]


def _pin(row: sqlite3.Row) -> Pin:
    return Pin(
        tool=row["tool"],
        hash=row["hash"],
        definition=json.loads(row["definition"]),
        status=row["status"],
        created_at=row["created_at"],
    )


def _approval(row: sqlite3.Row) -> Approval:
    return Approval(
        id=row["id"],
        binding=row["binding"],
        agent_id=row["agent_id"],
        session_id=row["session_id"],
        tool=row["tool"],
        args_redacted=json.loads(row["args_redacted"]),
        reasons=json.loads(row["reasons"]),
        status=row["status"],
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        decided_by=row["decided_by"],
    )


def _pin_event(tool: str, hash_: str, verdict: str, decided_by: str) -> dict[str, Any]:
    return {
        "kind": "pin_decision",
        "tool": tool,
        "definition_hash": hash_,
        "verdict": verdict,
        "decided_by": decided_by,
    }
