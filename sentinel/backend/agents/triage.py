"""
Triage agent.

Allowed tools: none (LLM reasoning only). Produces the initial severity and a
first hypothesis, which the orchestrator refines through investigation.
"""
import json
import re

from backend.llm import get_llm
from backend.state import SharedState

SYSTEM = (
    "You are the Triage agent of Sentinel, a DEFENSIVE SOC. Given a raw alert, "
    "assign an initial severity and a first hypothesis about what happened.\n"
    "Return ONLY a JSON object: "
    '{"severity": str, "hypotheses": [{"name": str, "confidence": float, "for": [str], "against": [str]}], '
    '"confidence": float, "missing_evidence": [str]}.\n'
    'If unsure, say "insufficient evidence" rather than guessing.'
)


def _parse(raw: str) -> dict:
    try:
        return json.loads(raw)
    except Exception:
        m = re.search(r"\{.*\}", raw, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except Exception:
                pass
    return {"severity": "Unknown", "hypotheses": [], "confidence": 0.5, "missing_evidence": []}


def run(state: SharedState) -> dict:
    alert = state["alert"]
    prompt = f"Triage this alert:\n{json.dumps(alert, indent=2)}"
    raw = get_llm().complete(prompt, system=SYSTEM, task="triage",
                             context={"alert": alert})
    p = _parse(raw)
    return {
        "severity": p.get("severity", "Unknown"),
        "hypotheses": [
            {"name": h["name"], "confidence": float(h["confidence"]),
             "for": h.get("for", []), "against": h.get("against", [])}
            for h in p.get("hypotheses", [])
        ],
        "confidence": float(p.get("confidence", 0.5)),
        "missing_evidence": p.get("missing_evidence", []),
    }
