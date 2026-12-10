# Sentinel — Defensive Multi-Agent SOC Analyst (MVP)

🚀 **[Launch Live Demo]([https://your-app.streamlit.app/](https://areeb-teslanova-sentinel-soc-analyst-sentinelapp-abstzi.streamlit.app/))**

A **local-only, free** MVP that investigates security alerts with a team of LLM
agents, **re-plans when evidence is missing**, and **acts only after human
approval**. All data is synthetic; no real systems or offensive code are used.

---

## 1. What you get

| Capability | Where |
|---|---|
| LLM reasoning (Gemini / Groq / Ollama / offline mock) | `backend/llm.py` |
| Shared investigation state (facts w/ `evidence_id`, hypotheses, missing-evidence) | `backend/state.py` |
| Least-privilege **tool broker** (Safety #1) | `backend/tools/broker.py` + `backend/safety/permissions.py` |
| Synthetic SIEM / intel / asset / action tools | `backend/tools/*` |
| Action **allow-list** + disruptive guard (Safety #2/#3) | `backend/safety/allowlist.py` + `backend/tools/actions.py` |
| **Sanitizer** for untrusted log text (Safety #4) | `backend/safety/sanitizer.py` |
| **Hash-chained audit log** in SQLite (Safety #5) | `backend/safety/audit.py` |
| Orchestrator plan / gap-check / re-plan loop | `backend/orchestrator.py` |
| Agents: triage, log_analysis, identity, threat_intel, summarizer, response | `backend/agents/*` |
| LangGraph workflow + **human-approval `interrupt`** + verifier | `backend/graph.py` |
| Streamlit UI (timeline, evidence, approve/reject, audit ✅/❌) | `app.py` |
| Evaluation harness vs `ground_truth.json` + baseline | `evaluation/*` |

All six Safety requirements are **implemented and tested** (see §6).

---

## 2. Quick start (offline, no API key)

```bash
cd sentinel
python -m venv .venv && source .venv/bin/activate   # optional but recommended
pip install -r requirements.txt

# No key needed: runs on the built-in MockLLM.
python step1_demo.py                 # tools + broker safety
python step2_demo.py                 # shared state + agents
python step3_demo.py                 # graph + re-plan loop
python step4_demo.py                 # approval gate + audit + verify
python tests/test_sentinel_safety.py # 5/5 safety tests
python evaluation/run_scenarios.py   # runs all 3 scenarios -> evaluation/results.md
streamlit run app.py                 # interactive UI
```

Everything above runs **without any API key** — it falls back to a deterministic
offline `MockLLM`. To use a real model, see §4.

---

## 3. Project layout

```
sentinel/
  app.py                      # Streamlit UI (single file)
  requirements.txt
  .env.example                # copy to .env and fill in keys
  data/
    threat_intel.json         # synthetic IP reputation feed
    assets.json               # users / devices / hosts inventory
    scenario_1_impossible_travel/   {alert,login_logs,endpoint_logs,ground_truth}.json
    scenario_2_lateral_movement/    ...
    scenario_3_benign_travel/       ...   (MUST end benign — false-positive suppression)
  backend/
    config.py                 # paths + .env loading + LLM selection
    state.py                  # SharedState TypedDict + apply_agent()
    orchestrator.py           # build_plan() + check_gaps() + derive_severity()
    graph.py                  # LangGraph: triage->plan->investigate->check_gaps->...->interrupt->execute->verify
    llm.py                    # provider switch (gemini/groq/ollama/mock)
    agents/{triage,log_analysis,identity,threat_intel,summarizer,response}.py
    tools/{broker,siem,intel,assets,actions}.py
    safety/{permissions,allowlist,sanitizer,audit}.py
    db/{database,models}.py   # SQLite bootstrap + AuditEntry
  evaluation/{run_scenarios,baseline_single_prompt}.py   -> results.md
  tests/test_sentinel_safety.py
  step1_demo.py ... step4_demo.py
```

---

## 4. Using a real LLM

```bash
cp .env.example .env
# edit .env:
#   LLM_PROVIDER=gemini
#   GEMINI_API_KEY=your_key_here        # https://aistudio.google.com/apikey
#   GEMINI_MODEL=gemini-1.5-flash
```

Switch providers by changing `LLM_PROVIDER` (no code changes):

| `LLM_PROVIDER` | Needs | Notes |
|---|---|---|
| `gemini` (default) | `GEMINI_API_KEY` | Google Gemini free tier, `response_mime_type=application/json` |
| `groq` | `GROQ_API_KEY`, `GROQ_MODEL` | Groq chat completions, JSON mode |
| `ollama` | `OLLAMA_BASE_URL` | local `ollama` server |
| `mock` | nothing | deterministic offline stand-in (default when no Gemini key) |

> If `LLM_PROVIDER=gemini` but no key is set, Sentinel **auto-falls back to the
> MockLLM** so the whole pipeline always runs free/offline.

---

## 5. How the investigation works (the re-plan loop)

```
triage ─▶ plan ─▶ investigate ─▶ check_gaps ─┬─ replan (missing & it<3) ─▶ plan …
                                            ├─ escalate (low conf / tool fail) ─▶ STOP, no action
                                            └─ proceed ─▶ summarize ─▶ propose ─▶ APPROVAL (interrupt)
                                                                              ├─ APPROVED ─▶ execute ─▶ verifier ─▶ END
                                                                              └─ REJECTED ─▶ no action
```

- **Iteration 1** reviews *only* authentication telemetry, so `post-login
  endpoint activity` is correctly listed as **missing evidence**.
- That forces a **RE-PLAN** (iteration 2) that pulls endpoint logs — in Scenario 1
  it finds the 5,000-file bulk download, pushing confidence 0.6 → 0.9.
- Disruptive actions (`propose_account_disable`, `propose_isolation`) **never run
  unless a human approves** the interrupt.

---

## 6. Safety requirements (all implemented & tested)

| # | Requirement | Implementation | Test |
|---|---|---|---|
| 1 | Per-agent least-privilege tool broker | `tools/broker.py` raises `PermissionError` + logs on out-of-allow-list calls | `test_broker_denies_unauthorized` |
| 2 | Action allow-list (`propose_action` only) | `safety/allowlist.py` + `tools/actions.py` reject anything else | `test_actions_allowlist` |
| 3 | Disruptive actions blocked w/o approval | `execute_action(..., approved=True)` guard | `test_actions_allowlist` |
| 4 | Sanitizer wraps/redacts untrusted logs | `safety/sanitizer.py` (`<<<UNTRUSTED_DATA>>>` fence + redaction) | `test_sanitizer_ignores_injection`, `test_injection_ignored_end_to_end` |
| 5 | Hash-chained audit log, `verify_chain()` | `safety/audit.py`: `entry_hash = sha256(prev_hash + json(step))` | `test_audit_chain` (tamper → `False`) |
| 6 | Confidence scores; facts ≠ hypotheses; "insufficient evidence" over guessing | `state.py` + agents return structured output | visible in demos / UI |

---

## 7. Evaluation

```bash
python evaluation/run_scenarios.py
```

Runs all scenarios through the full pipeline (human approval auto-confirmed),
compares to each `ground_truth.json`, and writes **`evaluation/results.md`**:

- **Detection correctness** — verdict vs ground truth
- **False-positive suppression** — benign scenarios correctly labelled benign
- **Time taken** per scenario
- **Number of re-plans**

It also runs the **single-prompt baseline** (`evaluation/baseline_single_prompt.py`)
for comparison. On the synthetic set both reach 3/3 verdicts, but the multi-agent
pipeline additionally provides an audit trail, evidence IDs, a re-plan
discipline, and a human-in-the-loop gate.

---

## 8. Adding a new scenario

1. Create `data/<your_scenario>/{alert,login_logs,endpoint_logs,ground_truth}.json`.
   - `alert.json` — `alert_id`, `user`, `events[]` (with `ip`, `city`, `host`).
   - `login_logs.json` — `{"records":[{ts,user,ip,city,device_id,mfa,result,host}]}`.
   - `endpoint_logs.json` — `{"records":[{ts,host,user,action,detail,...}]}`.
   - `ground_truth.json` — `expected_verdict/severity/confidence/escalate/replans/action`.
2. If new users/devices/hosts appear, register them in `data/assets.json`.
3. That's it — `evaluation/run_scenarios.py` and the Streamlit picker discover
   scenarios automatically (any folder under `data/` containing `alert.json`).

---

## 9. Running the UI

```bash
streamlit run app.py
```

- **Sidebar**: pick a scenario → **▶ Run investigation**.
- **Live timeline**: every agent step; RE-PLAN iterations highlighted.
- **Evidence panel**: facts (each tied to an `evidence_id`) vs hypotheses with
  confidence bars.
- **Approval box**: Approve / Reject drives the `interrupt`; after approval it
  shows execution + verification.
- **Audit log**: `Chain valid ✅ / ❌` from the hash-chained SQLite log.

---

## 10. Build log (how the MVP was assembled)

1. **Data + tools** — synthetic scenarios, SIEM/intel/asset/action tools, broker.
2. **Shared state + Log/Identity agents** — `SharedState`, LLM abstraction, agents.
3. **LangGraph + gap-check loop** — `build_plan`/`check_gaps`, the re-plan cycle.
4. **Audit log + approval gate** — `interrupt`, execute/verify, sanitizer, audit.
5. **Streamlit UI** — the four required areas.
6. **Scenarios 2 & 3 + evaluation** — lateral movement, benign travel, harness.

No external services, no offensive code — everything is local and synthetic.
