# Sentinel — Evaluation Results

Scenarios evaluated: **3**  | Detection correctness: **3/3**  | False-positive suppression: **1/1** benign correct  | Avg time: **0.238s**  | Avg re-plans: **1.0**


## Multi-agent pipeline vs ground truth

| Scenario | Expected | Actual | Sev (exp/act) | Replans (exp/act) | Time (s) | Conf | Verdict | Sev | Replan | Escalate | Action |
|---|---|---|---|---|---|---|---|---|---|---|---|
| scenario_1_impossible_travel | malicious | malicious | High/High | 1/1 | 0.155 | 0.9 | OK | OK | OK | OK | OK |
| scenario_2_lateral_movement | malicious | malicious | High/High | 1/1 | 0.212 | 0.9 | OK | OK | OK | OK | OK |
| scenario_3_benign_travel | benign | benign | Low/Low | 1/1 | 0.347 | 0.6 | OK | OK | OK | OK | OK |

## Single-prompt baseline vs ground truth

| Scenario | Expected | Baseline verdict | Correct |
|---|---|---|---|
| scenario_1_impossible_travel | malicious | malicious | OK |
| scenario_2_lateral_movement | malicious | malicious | OK |
| scenario_3_benign_travel | benign | benign | OK |

## Notes

- The pipeline uses a **re-plan loop**: iteration 1 reviews only authentication telemetry, which surfaces `post-login endpoint activity` as missing evidence; the RE-PLAN then pulls endpoint logs and closes the gap (1 re-plan per scenario here).
- **Safety**: all agent tool calls go through the least-privilege broker; disruptive actions execute only after the human-approval interrupt; every step is written to a hash-chained audit log.
- The single-prompt baseline receives the same alert + telemetry in one shot (no agents, no re-plan). On these synthetic cases it matches verdicts too, but it provides no audit trail, no evidence IDs, no human-in-the-loop gate, and no structured re-investigation when evidence is missing.