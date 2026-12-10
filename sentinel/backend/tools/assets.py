"""
Asset / identity tool. Reads the synthetic ``assets.json`` inventory.

``kind`` is one of: user | device | host.
"""
import json
from pathlib import Path
from typing import Optional

from backend.config import DATA_DIR


def get_asset(kind: str, key: str) -> dict:
    """Return an asset record of ``kind`` for ``key`` (e.g. user 'r.sharma')."""
    with open(DATA_DIR / "assets.json", "r", encoding="utf-8") as fh:
        assets = json.load(fh)

    bucket = assets.get(kind + "s")  # users/devices/hosts
    if bucket is None:
        raise ValueError(f"Unknown asset kind '{kind}' (expected user|device|host)")

    if key not in bucket:
        return {"kind": kind, "key": key, "found": False}

    return {"kind": kind, "key": key, "found": True, **bucket[key]}
