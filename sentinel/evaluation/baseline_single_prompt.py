"""
Baseline: single LLM prompt vs the multi-agent pipeline.

For each scenario we hand the SAME alert + raw telemetry to one LLM call (no
agents, no re-plan, no tools) and ask for a verdict. This is the comparison
point for ``run_scenarios.py``.

Run standalone:  python evaluation/baseline_single_prompt.py
"""
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from backend.config import DATA_DIR, load_json
from backend.llm import get_llm


def list_scenarios():
    return sorted(
        p.name for p in DATA_DIR.iterdir()
        if p.is_dir() and (p / "ground_truth.json").exists()
    )


def run_baseline():
    rows = []
    llm = get_llm()
    for name in list_scenarios():
        sd = DATA_DIR / name
        alert = load_json(sd / "alert.json")
        logins = load_json(sd / "login_logs.json")["records"]
        endpoint = load_json(sd / "endpoint_logs.json")["records"]
        gt = load_json(sd / "ground_truth.json")

        prompt = (
            "You are a senior SOC analyst. Given the alert and raw telemetry, "
            'decide if this is malicious or benign. Respond ONLY with JSON: '
            '{"verdict": "malicious"|"benign", "severity": str, '
            '"confidence": float, "action": str}.\n\n'
            f"ALERT:\n{json.dumps(alert, indent=2)}\n\n"
            f"LOGINS:\n{json.dumps(logins, indent=2)}\n\n"
            f"ENDPOINT:\n{json.dumps(endpoint, indent=2)}"
        )
        ctx = {"alert": alert, "logins": logins, "endpoint": endpoint}
        raw = llm.complete(prompt, task="baseline", context=ctx)
        try:
            out = json.loads(raw)
        except Exception:
            out = {"verdict": "error", "severity": "?", "confidence": 0.0, "action": "?"}

        rows.append({
            "scenario": name,
            "verdict": out.get("verdict"),
            "severity": out.get("severity"),
            "confidence": out.get("confidence"),
            "action": out.get("action"),
            "expected": gt["expected_verdict"],
            "correct": out.get("verdict") == gt["expected_verdict"],
        })
    return rows


if __name__ == "__main__":
    for r in run_baseline():
        print(r)
