"""
SQLite connection + schema bootstrap for Sentinel.

The hash-chained audit log (``backend/safety/audit.py``) stores its entries in
this database. Idempotent ``init_db()`` runs on import.
"""
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "db" / "sentinel.db"


def get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(str(DB_PATH), check_same_thread=False)


def init_db() -> None:
    conn = get_conn()
    conn.execute(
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
    conn.commit()
    conn.close()


# Bootstrap on import (safe to call repeatedly).
init_db()
