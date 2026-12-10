"""
Per-agent tool allow-lists (least privilege) — single source of truth.

The broker (``backend/tools/broker.py``) enforces these. An agent may only call
tools listed here; anything else raises ``PermissionError`` and is audited.
"""
from typing import List

# agent -> set of allowed tool names
AGENT_ALLOWLIST = {
    "triage": [],                                   # LLM reasoning only
    "log_analysis": ["query_logins", "query_endpoint"],
    "identity": ["get_asset", "query_logins"],
    "threat_intel": ["lookup_ip"],
    "summarizer": [],                               # read-only, reads state only
    "response": ["propose_action"],                 # propose ONLY, never execute
    "orchestrator": ["execute_action"],             # runs ONLY post-approval
    "verifier": ["query_logins", "query_endpoint"], # read-only re-query
}


def is_allowed(agent: str, tool: str) -> bool:
    return tool in AGENT_ALLOWLIST.get(agent, set())


def allowed_tools(agent: str) -> List[str]:
    return sorted(AGENT_ALLOWLIST.get(agent, set()))
