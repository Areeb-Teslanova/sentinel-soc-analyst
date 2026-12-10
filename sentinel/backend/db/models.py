"""Lightweight data models for persisted rows."""
from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class AuditEntry:
    id: int
    step: str
    prev_hash: str
    entry_hash: str
    payload: Dict[str, Any]
    ts: float
