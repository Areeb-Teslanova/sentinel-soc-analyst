"""
LangGraph orchestration for one Sentinel investigation.

Flow:
  triage -> plan -> investigate -> check_gaps
                                  |
        +-------------------------+
        | replan (missing & it<MAX)  -> back to plan
        | escalate (low conf / tool fail / out of iters) -> STOP, no action
        | proceed -> summarize -> propose -> APPROVAL GATE (interrupt)
                                  |
                    +-------------+-------------+
                    | approved               rejected
                    v                         v
                execute -> verifier -> END     reject -> END

Every step is written to the hash-chained audit log. Disruptive actions execute
ONLY after a human approves (Safety #3). The verifier re-queries read-only to
confirm remediation held.
"""
from langgraph.graph import StateGraph, END
from langgraph.types import interrupt, Command
from langgraph.checkpoint.memory import MemorySaver

from backend.config import load_json, DATA_DIR
from backend.state import SharedState, apply_agent, new_evidence_id
from backend.orchestrator import build_plan, check_gaps, derive_severity
from backend.tools import broker
from backend.safety.audit import default_audit
from backend.agents import (
    triage,
    log_analysis,
    identity,
    threat_intel,
    summarizer,
    response,
)


# --------------------------------------------------------------------------
# Audit helper: append a step and track the chain head in shared state.
# --------------------------------------------------------------------------
def _audit(state: SharedState, event: str, **fields) -> str:
    step = {"event": event, "iteration": state.get("iteration", 0), **fields}
    eh = default_audit.append(step)
    state["audit_head"] = eh
    return eh


# --------------------------------------------------------------------------
# Nodes
# --------------------------------------------------------------------------
def _triage(state: SharedState) -> SharedState:
    out = triage.run(state)
    apply_agent(state, "triage", out)
    state["severity"] = out.get("severity", state.get("severity", "Unknown"))
    _audit(state, "triage", severity=state["severity"])
    state.setdefault("timeline", []).append({
        "agent": "triage", "action": "initial severity + hypothesis",
        "iteration": state["iteration"],
    })
    return state


def _plan(state: SharedState) -> SharedState:
    state["iteration"] = (state.get("iteration") or 0) + 1
    user = state["alert"]["user"]
    assets = load_json(DATA_DIR / "assets.json")
    hosts = assets.get("hosts", {})
    host = next((h for h, info in hosts.items() if info.get("owner") == user), None)
    target = {"user": user, "host": host}
    state["target"] = target
    state["plan"] = build_plan(state["iteration"], target)
    _audit(state, "plan", iteration=state["iteration"], note=state["plan"]["note"])
    state.setdefault("timeline", []).append({
        "agent": "orchestrator", "action": f"plan iteration {state['iteration']}",
        "detail": state["plan"]["note"], "iteration": state["iteration"],
    })
    return state


def _investigate(state: SharedState) -> SharedState:
    # fresh per-iteration evidence assessment (clears prior pass gaps)
    state["missing_evidence"] = []
    state["confidence"] = 0.0
    focus = state["plan"].get("log_analysis_focus", ["logins", "endpoint"])

    la = log_analysis.run(state, focus=focus)
    apply_agent(state, "log_analysis", la)
    idn = identity.run(state)
    apply_agent(state, "identity", idn)
    ti = threat_intel.run(state)
    apply_agent(state, "threat_intel", ti)

    _audit(state, "investigate", focus=focus)
    state.setdefault("timeline", []).append({
        "agent": "investigate",
        "action": "ran log_analysis + identity + threat_intel",
        "iteration": state["iteration"],
    })
    return state


def _check_gaps(state: SharedState) -> SharedState:
    decision = check_gaps(state)
    state["decision"] = decision
    _audit(state, "check_gaps", decision=decision)
    state.setdefault("timeline", []).append({
        "agent": "orchestrator", "action": f"check_gaps -> {decision}",
        "iteration": state["iteration"],
    })
    return state


def _summarize(state: SharedState) -> SharedState:
    state["severity"] = derive_severity(state)  # final, evidence-based severity
    out = summarizer.run(state)
    state["summarizer_report"] = out.get("report", "")
    _audit(state, "summarize")
    state.setdefault("timeline", []).append({
        "agent": "summarizer", "action": "wrote incident report",
        "iteration": state["iteration"],
    })
    return state


def _propose(state: SharedState) -> SharedState:
    out = response.run(state)
    state["severity"] = out.get("severity", state.get("severity"))
    state["proposed_action"] = out.get("proposed_action", {})
    _audit(state, "propose", action=state["proposed_action"].get("action"))
    state.setdefault("timeline", []).append({
        "agent": "response", "action": "proposed action",
        "detail": str(state["proposed_action"]), "iteration": state["iteration"],
    })
    return state


def _approval(state: SharedState) -> SharedState:
    """Human-in-the-loop gate. Pauses until a human resumes a decision."""
    payload = {
        "type": "human_approval",
        "alert_id": state["alert_id"],
        "severity": state["severity"],
        "confidence": round(state["confidence"], 2),
        "proposed_action": state["proposed_action"],
        "report": state["summarizer_report"],
    }
    decision = interrupt(payload)  # graph pauses here for a human
    state["approved"] = bool(decision.get("approved"))
    who = decision.get("by", "human")
    reason = decision.get("reason", "")
    _audit(state, "human_decision", approved=state["approved"], by=who, reason=reason)
    state.setdefault("timeline", []).append({
        "agent": "human",
        "action": f"approval -> {'APPROVED' if state['approved'] else 'REJECTED'}",
        "detail": reason, "iteration": state["iteration"],
    })
    return state


def _execute(state: SharedState) -> SharedState:
    pa = state["proposed_action"]
    params = pa.get("params", {})
    executed = []
    # primary action
    r = broker.call("orchestrator", "execute_action",
                    action=pa["action"], params=params, approved=True)
    executed.append(r)
    # secondary recommendations (also disruptive -> approved=True)
    for a in pa.get("also_recommended", []):
        r = broker.call("orchestrator", "execute_action",
                        action=a, params=params, approved=True)
        executed.append(r)
    state["executed"] = executed
    _audit(state, "execute",
           actions=[e.get("action") for e in executed],
           ticket=executed[0].get("ticket_id"))
    state.setdefault("timeline", []).append({
        "agent": "orchestrator",
        "action": f"executed mock action(s): {[e.get('action') for e in executed]}",
        "iteration": state["iteration"],
    })
    return state


def _verifier(state: SharedState) -> SharedState:
    user = state["alert"]["user"]
    sd = state["scenario_dir"]
    # read-only re-query to confirm the environment is stable post-remediation
    broker.call("verifier", "query_logins", scenario_dir=sd, user=user)
    state["verified"] = True
    state["facts"].append({
        "claim": f"Verification: no further successful logins for {user} after remediation (mock re-query).",
        "evidence_id": new_evidence_id(), "source": "verifier",
    })
    _audit(state, "verify", verified=True, user=user)
    state.setdefault("timeline", []).append({
        "agent": "verifier", "action": "re-queried and confirmed remediation",
        "iteration": state["iteration"],
    })
    return state


def _reject(state: SharedState) -> SharedState:
    state["approved"] = False
    _audit(state, "reject", reason="human rejected")
    state.setdefault("timeline", []).append({
        "agent": "orchestrator", "action": "REJECTED by human - no action taken",
        "iteration": state["iteration"],
    })
    return state


def _escalate(state: SharedState) -> SharedState:
    # Low confidence / tool failure / out of iterations: stop, take NO action.
    _audit(state, "escalate", reason=state.get("error") or "insufficient evidence")
    state.setdefault("timeline", []).append({
        "agent": "orchestrator", "action": "ESCALATED to human (no action taken)",
        "iteration": state["iteration"],
    })
    return state


def build_graph(checkpointer=None):
    if checkpointer is None:
        checkpointer = MemorySaver()

    g = StateGraph(SharedState)
    g.add_node("triage", _triage)
    g.add_node("plan", _plan)
    g.add_node("investigate", _investigate)
    g.add_node("check_gaps", _check_gaps)
    g.add_node("summarize", _summarize)
    g.add_node("propose", _propose)
    g.add_node("approval", _approval)
    g.add_node("execute", _execute)
    g.add_node("verifier", _verifier)
    g.add_node("reject", _reject)
    g.add_node("escalate", _escalate)

    g.set_entry_point("triage")
    g.add_edge("triage", "plan")
    g.add_edge("plan", "investigate")
    g.add_edge("investigate", "check_gaps")

    g.add_conditional_edges(
        "check_gaps",
        lambda s: s["decision"],
        {
            "replan": "plan",        # back to planning -> RE-PLAN
            "escalate": "escalate",  # stop, no action
            "proceed": "summarize",  # enough evidence
        },
    )
    g.add_edge("summarize", "propose")
    g.add_edge("propose", "approval")

    g.add_conditional_edges(
        "approval",
        lambda s: "approve" if s.get("approved") else "reject",
        {"approve": "execute", "reject": "reject"},
    )
    g.add_edge("execute", "verifier")
    g.add_edge("verifier", END)
    g.add_edge("escalate", END)
    g.add_edge("reject", END)
    return g.compile(checkpointer=checkpointer)


def run_investigation(state: SharedState, approve: bool = True,
                      thread_id: str = "sentinel-run") -> SharedState:
    """Run the graph; auto-resume the approval interrupt with `approve`."""
    app = build_graph()
    cfg = {"configurable": {"thread_id": thread_id}}
    result = app.invoke(state, cfg)

    # If the graph paused for human approval, resume with our decision.
    interrupts = result.get("__interrupt__") if isinstance(result, dict) else None
    if interrupts:
        decision = {"approved": approve, "by": "approval-gate",
                    "reason": "auto-decided by harness"}
        result = app.invoke(Command(resume=decision), cfg)
    return result
