"""
Step 3 demo (updated for the Step 4 graph): the LangGraph orchestration with the
gap-check / re-plan loop, continuing through approval -> execute -> verify.

Run from the repo root:
    python step3_demo.py
"""
from backend.config import scenario_dir, load_json
from backend.state import init_state
from backend.graph import run_investigation


def main():
    sd = scenario_dir("scenario_1_impossible_travel")
    alert = load_json(sd / "alert.json")
    state = init_state(alert, sd)
    final = run_investigation(state, approve=True, thread_id="step3")

    print("==================== LIVE TIMELINE ====================")
    for t in final["timeline"]:
        is_replan = ("RE-PLAN" in (t.get("detail") or "")
                     or t.get("action") == "check_gaps -> replan")
        marker = "  <<RE-PLAN>>" if is_replan else ""
        line = f"  [{t['agent']:<12}] {t['action']}"
        if t.get("detail"):
            line += f"  -- {t['detail']}"
        print(line + marker)

    print("\n==================== VERDICT ====================")
    print(f"  iterations : {final['iteration']}")
    print(f"  re-plans   : {sum(1 for t in final['timeline'] if t.get('action') == 'check_gaps -> replan')}")
    print(f"  severity   : {final['severity']}")
    print(f"  confidence : {final['confidence']:.2f}")
    print(f"  decision   : {final['decision']}")
    print(f"  approved   : {final['approved']}")
    print(f"  verified   : {final['verified']}")
    print(f"  missing    : {final['missing_evidence']}")

    print("\n==================== PROPOSED ACTION ====================")
    print(" ", final["proposed_action"])


if __name__ == "__main__":
    main()
