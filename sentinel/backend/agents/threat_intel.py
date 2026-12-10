"""
Threat Intel agent.

Allowed tool (enforced by broker): lookup_ip. It enriches the alert's source
IPs with reputation data and emits a fact when an IP is malicious/suspicious.
This agent is tool-driven (deterministic); it does not need the LLM to look up
a feed.
"""
from typing import List

from backend.state import SharedState
from backend.tools import broker


def run(state: SharedState) -> dict:
    alert = state["alert"]
    ips = {e.get("ip") for e in alert.get("events", []) if e.get("ip")}
    facts: List[dict] = []
    malicious = False

    for ip in ips:
        ti = broker.call("threat_intel", "lookup_ip", ip=ip)
        rep = ti.get("reputation", "unknown")
        if rep in ("malicious", "suspicious"):
            malicious = True
            labels = ", ".join(ti.get("labels", [])) or "no labels"
            facts.append({
                "claim": f"Source IP {ip} is {rep} ({labels}).",
                "source": "threat_intel",
            })

    return {
        "facts": facts,
        "hypotheses": [],
        "confidence": 0.9 if malicious else 0.4,
        "missing_evidence": [],
    }
