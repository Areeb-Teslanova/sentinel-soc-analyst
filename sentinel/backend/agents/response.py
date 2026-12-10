"""
Response agent.

CRITICAL: this agent may ONLY call the ``propose_action`` tool (enforced by the
broker). It never executes anything. Based on severity it proposes a
disruptive or non-disruptive action; execution happens later, only after a human
approves (Step 4 approval gate).
"""
from backend.state import SharedState
from backend.tools import broker
from backend.orchestrator import derive_severity


def run(state: SharedState) -> dict:
    # Severity is derived from the evidence, not just the initial triage guess.
    severity = derive_severity(state)
    target = state.get("target", {})
    user = target.get("user") or state["alert"]["user"]
    host = target.get("host")

    if severity in ("High", "Critical"):
        primary = "propose_account_disable"
        also = ["propose_isolation"]
        params = {"user": user}
        if host:
            params["host"] = host
    elif severity == "Medium":
        primary = "create_ticket"
        also = ["notify_analyst"]
        params = {"user": user}
    else:
        primary = "notify_analyst"
        also = []
        params = {"user": user}

    # The ONLY tool this agent is allowed to call.
    proposal = broker.call("response", "propose_action", action=primary, params=params)

    return {
        "severity": severity,
        "proposed_action": {
            "action": primary,
            "also_recommended": also,
            "params": proposal.get("params", {}),
            "requires_approval": proposal.get("requires_approval", False),
        },
    }
