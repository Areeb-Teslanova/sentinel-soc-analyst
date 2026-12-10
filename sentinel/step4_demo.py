"""
Step 4 demo: approval gate + execute/verify + hash-chained audit.

Run from the repo root:
    python step4_demo.py

Shows:
  - Scenario 1 with human APPROVE  -> executes disable+isolate, verifier confirms
  - Scenario 1 with human REJECT  -> no action taken
  - Audit chain validity, and how tampering is detected (on an isolated in-memory log)
"""
import sqlite3

from backend.config import scenario_dir, load_json
from backend.state import init_state
from backend.graph import run_investigation
from backend.safety.audit import AuditLog


def _show(final, title):
    print(f"\n===== {title} =====")
    for t in final["timeline"]:
        mark = "  <<RE-PLAN>>" if ("RE-PLAN" in (t.get("detail") or "")
                                   or t.get("action") == "check_gaps -> replan") else ""
        line = f"  [{t['agent']:<12}] {t['action']}"
        if t.get("detail"):
            line += f"  -- {t['detail']}"
        print(line + mark)
    print(f"  -> severity={final['severity']} confidence={final['confidence']:.2f} "
          f"decision={final['decision']} approved={final['approved']} verified={final['verified']}")
    print(f"  -> proposed : {final['proposed_action']}")


def main():
    sd = scenario_dir("scenario_1_impossible_travel")
    alert = load_json(sd / "alert.json")

    print("########## SCENARIO 1 — HUMAN APPROVES ##########")
    s1 = init_state(alert, sd)
    final_ok = run_investigation(s1, approve=True, thread_id="s1-approve")
    _show(final_ok, "APPROVED PATH")
    from backend.safety.audit import default_audit
    print(f"  -> audit chain valid: {default_audit.verify_chain()}")

    print("\n########## SCENARIO 1 — HUMAN REJECTS ##########")
    s2 = init_state(alert, sd)
    final_no = run_investigation(s2, approve=False, thread_id="s1-reject")
    _show(final_no, "REJECTED PATH")

    print("\n########## AUDIT INTEGRITY (isolated in-memory log) ##########")
    mem = AuditLog(sqlite3.connect(":memory:"))
    for i in range(4):
        mem.append({"event": f"step{i}", "x": i})
    print(f"  chain valid before tamper: {mem.verify_chain()}  (expected True)")
    entries = mem.entries()
    mem.tamper(entries[2].id, {"event": "step2", "x": 999})  # rewrite w/o re-hashing
    print(f"  chain valid after tamper : {mem.verify_chain()}  (expected False)")


if __name__ == "__main__":
    main()
