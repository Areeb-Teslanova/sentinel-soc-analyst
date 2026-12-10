"""
Hash-chained audit log (Safety requirement #5).

Each entry is chained:  entry_hash = sha256(prev_hash + json(step))

Because every entry commits to the previous one, tampering with any historical
payload breaks the chain — ``verify_chain()`` returns False. This gives a
tamper-evident, append-only record of every investigation step, human decision,
and action.

Default instance writes to the shared SQLite DB; tests use isolated in-memory
or temp DBs.
"""
import hashlib
import json
import sqlite3
import time
from typing import List, Optional

from backend.db.database import get_conn
from backend.db.models import AuditEntry

GENESIS_PREV = "0" * 64


def _hash(prev_hash: str, step: dict) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode("utf-8"))
    h.update(json.dumps(step, sort_keys=True).encode("utf-8"))
    return h.hexdigest()


class AuditLog:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self._ensure_genesis()

    def _ensure_genesis(self) -> None:
        # Be self-sufficient: create the table if this connection doesn't have it.
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                step        TEXT,
                prev_hash   TEXT,
                entry_hash  TEXT,
                payload     TEXT,
                ts          REAL
            )
            """
        )
        cur = self.conn.execute("SELECT COUNT(*) FROM audit")
        if cur.fetchone()[0] == 0:
            genesis = {"event": "GENESIS"}
            gh = _hash(GENESIS_PREV, genesis)
            self.conn.execute(
                "INSERT INTO audit (step, prev_hash, entry_hash, payload, ts) "
                "VALUES (?,?,?,?,?)",
                ("GENESIS", GENESIS_PREV, gh, json.dumps(genesis), time.time()),
            )
            self.conn.commit()

    def append(self, step: dict) -> str:
        """Append a step; returns the new entry hash."""
        row = self.conn.execute(
            "SELECT entry_hash FROM audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev = row[0] if row else GENESIS_PREV
        eh = _hash(prev, step)
        self.conn.execute(
            "INSERT INTO audit (step, prev_hash, entry_hash, payload, ts) "
            "VALUES (?,?,?,?,?)",
            (step.get("event", "step"), prev, eh,
             json.dumps(step, sort_keys=True), time.time()),
        )
        self.conn.commit()
        return eh

    def entries(self) -> List[AuditEntry]:
        rows = self.conn.execute(
            "SELECT id, step, prev_hash, entry_hash, payload, ts "
            "FROM audit ORDER BY id"
        ).fetchall()
        return [
            AuditEntry(r[0], r[1], r[2], r[3], json.loads(r[4]), r[5])
            for r in rows
        ]

    def verify_chain(self) -> bool:
        """Return True iff every entry's hash matches its committed chain."""
        rows = self.conn.execute(
            "SELECT prev_hash, entry_hash, payload FROM audit ORDER BY id"
        ).fetchall()
        prev = GENESIS_PREV
        for prev_hash, entry_hash, payload in rows:
            if prev_hash != prev:
                return False
            if _hash(prev, json.loads(payload)) != entry_hash:
                return False
            prev = entry_hash
        return True

    def tamper(self, entry_id: int, new_payload: dict) -> None:
        """Test helper: rewrite a payload WITHOUT recomputing hashes."""
        self.conn.execute(
            "UPDATE audit SET payload=? WHERE id=?",
            (json.dumps(new_payload, sort_keys=True), entry_id),
        )
        self.conn.commit()


# Shared default instance (used by the running app).
default_audit = AuditLog(get_conn())
