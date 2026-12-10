"""
Fake SIEM tools. They read the synthetic JSON log files from a scenario folder.

NOTE: all "logs" are local synthetic JSON. These functions perform simple
filtering by the keyword arguments supplied. The caller must pass
``scenario_dir`` (a pathlib.Path or str) pointing at the scenario folder that
contains ``login_logs.json`` / ``endpoint_logs.json``.
"""
import json
from pathlib import Path
from typing import List, Optional


def _load(scenario_dir, filename: str) -> dict:
    with open(Path(scenario_dir) / filename, "r", encoding="utf-8") as fh:
        return json.load(fh)


def query_logins(
    scenario_dir,
    user: Optional[str] = None,
    ip: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
) -> List[dict]:
    """Return login records, optionally filtered."""
    records = _load(scenario_dir, "login_logs.json")["records"]
    out = []
    for r in records:
        if user is not None and r.get("user") != user:
            continue
        if ip is not None and r.get("ip") != ip:
            continue
        if since is not None and r.get("ts", "") < since:
            continue
        if until is not None and r.get("ts", "") > until:
            continue
        out.append(r)
    return out


def query_endpoint(
    scenario_dir,
    user: Optional[str] = None,
    host: Optional[str] = None,
    since: Optional[str] = None,
) -> List[dict]:
    """Return endpoint activity records, optionally filtered."""
    records = _load(scenario_dir, "endpoint_logs.json")["records"]
    out = []
    for r in records:
        if user is not None and r.get("user") != user:
            continue
        if host is not None and r.get("host") != host:
            continue
        if since is not None and r.get("ts", "") < since:
            continue
        out.append(r)
    return out
