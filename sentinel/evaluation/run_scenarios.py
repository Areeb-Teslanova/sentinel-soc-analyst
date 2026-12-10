"""
Evaluation harness for Sentinel.

Runs every scenario through the full LangGraph pipeline (with human approval
auto-confirmed), compares results to ``ground_truth.json``, and reports:
  - detection correctness        (verdict match)
  - false-positive suppression   (benign scenarios correctly labelled benign)
  - per-scenario time taken
  - number of re-plans
It also runs the single-prompt baseline and writes everything to
``evaluation/results.md``.

Run from the repo root:  python evaluation/run_scenarios.py
"""
import os
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from backend.config import DATA_DIR, load_json
from backend.state import init_state
from backend.graph import run_investigation
from backend.safety.allowlist import is_disruptive
from evaluation.baseline_single_prompt import run_baseline


def list_scenarios():
    return sorted(
        p.name for p in DATA_DIR.iterdir()
        if p.is_dir() and (p / "ground_truth.json").exists()
    )


def count_replans(timeline):
    return sum(1 for t in timeline if t.get("action") == "check_gaps -> replan")


def actual_verdict(final):
    pa = final.get("proposed_action", {})
    actions = [pa.get("action")] + list(pa.get("also_recommended", []))
    return "malicious" if any(is_disruptive(a) for a in actions) else "benign"


def evaluate():
    rows = []
    for name in list_scenarios():
        sd = DATA_DIR / name
        alert = load_json(sd / "alert.json")
        gt = load_json(sd / "ground_truth.json")

        state = init_state(alert, sd)
        t0 = time.perf_counter()
        final = run_investigation(state, approve=True, thread_id=f"eval-{name}")
        dt = time.perf_counter() - t0

        verdict = actual_verdict(final)
        sev = final.get("severity")
        replans = count_replans(final.get("timeline", []))
        pa = final.get("proposed_action", {})
        actual_actions = set([pa.get("action")] + list(pa.get("also_recommended", [])))

        rows.append({
            "scenario": name,
            "verdict_ok": verdict == gt["expected_verdict"],
            "severity_ok": sev == gt["expected_severity"],
            "replans_ok": replans == gt.get("expected_replans", 1),
            "escalate_ok": (verdict == "malicious") == gt["expected_escalate"],
            "action_ok": set(gt["expected_action"]).issubset(actual_actions),
            "expected": gt["expected_verdict"], "actual": verdict,
            "expected_sev": gt["expected_severity"], "actual_sev": sev,
            "expected_replans": gt.get("expected_replans", 1), "actual_replans": replans,
            "time_s": round(dt, 3),
            "confidence": round(final.get("confidence", 0.0), 2),
        })
    return rows


def _md(rows, baseline):
    n = len(rows)
    correct = sum(r["verdict_ok"] for r in rows)
    benign = [r for r in rows if r["expected"] == "benign"]
    fp_ok = sum(1 for r in benign if r["actual"] == "benign")
    avg_time = sum(r["time_s"] for r in rows) / n if n else 0
    avg_replans = sum(r["actual_replans"] for r in rows) / n if n else 0

    lines = []
    lines.append("# Sentinel — Evaluation Results\n")
    lines.append(f"Scenarios evaluated: **{n}**  "
                 f"| Detection correctness: **{correct}/{n}**  "
                 f"| False-positive suppression: **{fp_ok}/{len(benign)}** benign correct  "
                 f"| Avg time: **{avg_time:.3f}s**  "
                 f"| Avg re-plans: **{avg_replans:.1f}**\n")
    lines.append("\n## Multi-agent pipeline vs ground truth\n")
    lines.append("| Scenario | Expected | Actual | Sev (exp/act) | Replans (exp/act) | Time (s) | Conf | Verdict | Sev | Replan | Escalate | Action |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        lines.append(
            f"| {r['scenario']} | {r['expected']} | {r['actual']} | "
            f"{r['expected_sev']}/{r['actual_sev']} | {r['expected_replans']}/{r['actual_replans']} | "
            f"{r['time_s']} | {r['confidence']} | "
            f"{'OK' if r['verdict_ok'] else 'X'} | "
            f"{'OK' if r['severity_ok'] else 'X'} | "
            f"{'OK' if r['replans_ok'] else 'X'} | "
            f"{'OK' if r['escalate_ok'] else 'X'} | "
            f"{'OK' if r['action_ok'] else 'X'} |"
        )

    lines.append("\n## Single-prompt baseline vs ground truth\n")
    lines.append("| Scenario | Expected | Baseline verdict | Correct |")
    lines.append("|---|---|---|---|")
    for b in baseline:
        lines.append(f"| {b['scenario']} | {b['expected']} | {b['verdict']} | "
                     f"{'OK' if b['correct'] else 'X'} |")

    lines.append("\n## Notes\n")
    lines.append("- The pipeline uses a **re-plan loop**: iteration 1 reviews only "
                 "authentication telemetry, which surfaces `post-login endpoint "
                 "activity` as missing evidence; the RE-PLAN then pulls endpoint "
                 "logs and closes the gap (1 re-plan per scenario here).")
    lines.append("- **Safety**: all agent tool calls go through the least-privilege "
                 "broker; disruptive actions execute only after the human-approval "
                 "interrupt; every step is written to a hash-chained audit log.")
    lines.append("- The single-prompt baseline receives the same alert + telemetry in "
                 "one shot (no agents, no re-plan). On these synthetic cases it matches "
                 "verdicts too, but it provides no audit trail, no evidence IDs, no "
                 "human-in-the-loop gate, and no structured re-investigation when "
                 "evidence is missing.")
    return "\n".join(lines)


def main():
    rows = evaluate()
    baseline = run_baseline()
    md = _md(rows, baseline)
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.md")
    with open(out, "w", encoding="utf-8") as f:
        f.write(md)

    # console summary
    for r in rows:
        print(f"[{'OK' if r['verdict_ok'] else 'X'}] {r['scenario']:<28} "
              f"verdict={r['actual']:<9} sev={r['actual_sev']:<6} "
              f"replans={r['actual_replans']} time={r['time_s']}s conf={r['confidence']}")
    print(f"\nWrote {out}")


if __name__ == "__main__":
    main()
