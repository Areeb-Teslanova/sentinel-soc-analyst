"""
Threat-intel tool. Looks up an IP in the synthetic ``threat_intel.json`` feed.
"""
import json
from pathlib import Path
from typing import Optional

from backend.config import DATA_DIR


def lookup_ip(ip: str) -> dict:
    """Return the threat-intel record for ``ip`` or an 'unknown' placeholder."""
    with open(DATA_DIR / "threat_intel.json", "r", encoding="utf-8") as fh:
        feeds = json.load(fh)["feeds"]

    for entry in feeds:
        if entry.get("ip") == ip:
            return entry

    return {
        "ip": ip,
        "reputation": "unknown",
        "labels": [],
        "source": "synthetic_ti",
    }
