"""
Shared state for the Sentinel investigation pipeline.

A single ``SharedState`` (a TypedDict) is threaded through every LangGraph
node. We deliberately separate *facts* (each tied to an ``evidence_id``) from
*hypotheses* (named, scored, with supporting/refuting points) so the
summarizer and human reviewer can tell proven evidence from speculation.

If a sub-agent cannot confirm something, it returns "insufficient evidence"
rather than guessing (Safety requirement #6).
"""
from typing import TypedDict, List, Optional


# ---- Evidence id helper (monotonic, reset per investigation) ----------------
_evidence_seq = 0


def reset_evidence_ids() -> None:
    global _evidence_seq
    _evidence_seq = 0


def new_evidence_id() -> str:
    global _evidence_seq
    _evidence_seq += 1
    return f"E{_evidence_seq}"


class Fact(TypedDict):
    claim: str
    evidence_id: str
    source: str


# Hypotheses use the reserved words "for"/"against", so we declare the
# TypedDict with the functional syntax (string keys allow non-identifiers).
Hypothesis = TypedDict(
    "Hypothesis",
    {
        "name": str,
        "confidence": float,
        "for": List[str],
        "against": List[str],
    },
)


class SharedState(TypedDict, total=False):
    alert_id: str
    alert: dict
    scenario_dir: str
    target: dict                      # {user, host} resolved by the planner
    plan: dict
    facts: List[Fact]
    hypotheses: List[Hypothesis]
    missing_evidence: List[str]
    iteration: int
    severity: str
    confidence: float
    proposed_action: dict
    executed: list                    # mock execution receipts
    approved: Optional[bool]          # None until a human decides
    verified: bool
    audit_head: str                   # hash of the latest audit entry
    # per-agent scratch + orchestration bookkeeping
    summarizer_report: str
    agent_findings: dict
    timeline: List[dict]
    decision: str                     # last check_gaps verdict
    error: Optional[str]


def init_state(alert: dict, scenario_dir) -> SharedState:
    """Build a fresh investigation state for one alert."""
    reset_evidence_ids()
    return {
        "alert_id": alert.get("alert_id", ""),
        "alert": alert,
        "scenario_dir": str(scenario_dir),
        "target": {},
        "plan": {},
        "facts": [],
        "hypotheses": [],
        "missing_evidence": [],
        "iteration": 0,
        "severity": "Unknown",
        "confidence": 0.0,
        "proposed_action": {},
        "approved": None,
        "verified": False,
        "audit_head": "",
        "summarizer_report": "",
        "agent_findings": {},
        "timeline": [],
        "decision": "",
        "error": None,
    }


def apply_agent(state: SharedState, agent: str, result: dict) -> SharedState:
    """Merge one agent's findings into shared state (deduplicating).

    Evidence IDs are assigned here (contiguous) so the audit trail is clean,
    and near-duplicate 'missing evidence' notes are collapsed.
    """
    for f in result.get("facts", []):
        if not any(x["claim"] == f["claim"] for x in state["facts"]):
            state["facts"].append({
                "claim": f["claim"],
                "evidence_id": new_evidence_id(),
                "source": f.get("source", ""),
            })

    for h in result.get("hypotheses", []):
        if not any(x["name"] == h["name"] for x in state["hypotheses"]):
            state["hypotheses"].append(h)

    for m in result.get("missing_evidence", []):
        if m in state["missing_evidence"]:
            continue
        # collapse near-duplicates (e.g. two notes about endpoint review)
        if any(("endpoint" in m.lower() and "endpoint" in x.lower()) or
               ("post-login" in m.lower() and "post-login" in x.lower())
               for x in state["missing_evidence"]):
            continue
        state["missing_evidence"].append(m)

    if "agent_findings" not in state:
        state["agent_findings"] = {}
    state["agent_findings"][agent] = result

    if "confidence" in result:
        state["confidence"] = max(state.get("confidence", 0.0), float(result["confidence"]))
    return state
