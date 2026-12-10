"""
Orchestrator brain: planning + gap checking (the re-plan loop).

The orchestrator decides, per iteration, which evidence each sub-agent should
pull. Crucially, iteration 1 deliberately omits endpoint logs so that
"post-login activity" surfaces as MISSING evidence - this is what forces the
re-plan that makes Scenario 1's confidence jump from ~0.6 to ~0.9.

check_gaps() is the decision node:
  - missing evidence AND iteration < MAX -> "replan"
  - missing evidence AND iteration >= MAX -> "escalate" (give up safely)
  - confidence too low OR a tool failed  -> "escalate" (no action without proof)
  - otherwise                            -> "proceed"
"""
from typing import List

MAX_ITERATIONS = 3          # hard cap on re-plans (spec)
LOW_CONFIDENCE = 0.5        # below this we escalate, never act


def build_plan(iteration: int, target: dict) -> dict:
    """Construct the plan for a given iteration."""
    # Iteration 1 = authentication only (so the endpoint gap appears).
    focus = ["logins"] if iteration == 1 else ["logins", "endpoint"]
    note = (
        "first pass: review authentication telemetry only"
        if iteration == 1
        else "RE-PLAN: also review post-login endpoint activity (file access / exfiltration)"
    )
    return {
        "iteration": iteration,
        "agents": ["log_analysis", "identity", "threat_intel"],
        "log_analysis_focus": focus,
        "target": target,
        "note": note,
    }


def check_gaps(state) -> str:
    """Decide the next routing based on accumulated evidence."""
    it = state.get("iteration", 0)
    missing = state.get("missing_evidence", [])

    if missing and it < MAX_ITERATIONS:
        return "replan"
    if missing and it >= MAX_ITERATIONS:
        state["error"] = "max iterations reached with missing evidence"
        return "escalate"
    if state.get("confidence", 0.0) < LOW_CONFIDENCE or state.get("error"):
        return "escalate"
    return "proceed"


def derive_severity(state) -> str:
    """Evidence-based severity used by the Response agent.

    Looks at the accumulated facts for high/medium/benign indicators so the
    benign business-trip scenario is correctly downgraded to Low.
    """
    text = " ".join(f["claim"].lower() for f in state.get("facts", []))
    high = ["malicious", "bulk download", "compromise", "psexec",
            "lateral", "outbound_c2", "mimikatz", "ntdsutil"]
    if any(k in text for k in high):
        return "High"
    if "suspicious" in text:
        return "Medium"
    return "Low"
