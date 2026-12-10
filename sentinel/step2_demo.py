"""
Step 2 demo: shared state + Log Analysis & Identity agents.

Run from the repo root:
    python step2_demo.py

Uses the offline MockLLM by default (no API key needed). Set LLM_PROVIDER=gemini
and GEMINI_API_KEY in .env to use the real model.

This demo simulates the orchestrator's behaviour across two iterations:
  PASS 1 (first plan): only 'logins' in scope -> confidence ~0.6, endpoint
                       activity flagged as MISSING evidence.
  PASS 2 (RE-PLAN)   : add 'endpoint' to scope -> bulk download of 5000 files
                       found, confidence rises to ~0.9.
"""
from backend.config import scenario_dir, load_json
from backend.state import init_state, apply_agent
from backend.agents import log_analysis, identity


def _print_state(state):
    print(f"\n  overall confidence = {state['confidence']:.2f}")
    print(f"  missing evidence   = {state['missing_evidence']}")
    print("  FACTS:")
    for f in state["facts"]:
        print(f"    [{f['evidence_id']}] ({f['source']}) {f['claim']}")
    print("  HYPOTHESES:")
    for h in state["hypotheses"]:
        print(f"    - {h['name']}  (conf={h['confidence']:.2f})")


def run_iteration(state, focus, label):
    print(f"\n===== {label} (log_analysis focus={focus}) =====")
    la = log_analysis.run(state, focus=focus)
    apply_agent(state, "log_analysis", la)
    idn = identity.run(state)
    apply_agent(state, "identity", idn)
    _print_state(state)


def main():
    sd = scenario_dir("scenario_1_impossible_travel")
    alert = load_json(sd / "alert.json")
    state = init_state(alert, sd)

    # Iteration 1: orchestrator's first plan only asked about logins.
    state["iteration"] = 1
    run_iteration(state, ["logins"], "PASS 1 (first plan)")

    # Iteration 2: orchestrator RE-PLANS and adds endpoint telemetry.
    state["iteration"] = 2
    run_iteration(state, ["logins", "endpoint"], "PASS 2 (RE-PLAN, add endpoint)")


if __name__ == "__main__":
    main()
