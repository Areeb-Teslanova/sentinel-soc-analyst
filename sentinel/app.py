"""
Sentinel — Streamlit UI (single file).

Four areas (as specified):
  1. Alert picker + Run button (sidebar)
  2. Live timeline — which agent did what, with RE-PLAN highlighted
  3. Evidence panel — facts vs hypotheses, with confidence bars
  4. Approval box — Approve / Reject (human-in-the-loop via LangGraph interrupt)
     + Audit log with "Chain valid ✅ / ❌"

The UI drives the same LangGraph built in backend/graph.py. When the graph hits
the human-approval interrupt, the UI pauses and shows the approval box; the
decision is resumed into the graph, which then executes (only if approved) and
verifies.
"""
from pathlib import Path

import streamlit as st
from langgraph.types import Command

from backend.config import DATA_DIR, load_json
from backend.state import init_state
from backend.graph import build_graph
from backend.safety.audit import default_audit


def list_scenarios():
    return sorted(
        p.name for p in DATA_DIR.iterdir()
        if p.is_dir() and (p / "alert.json").exists()
    )


def render_timeline(timeline):
    st.subheader("🧭 Live Timeline")
    if not timeline:
        st.caption("No steps yet — pick a scenario and press Run.")
        return
    for t in timeline:
        is_replan = ("RE-PLAN" in (t.get("detail") or "")
                     or t.get("action") == "check_gaps -> replan")
        icon = "🔄" if is_replan else "•"
        line = f"**{t['agent']}**: {t['action']}"
        if t.get("detail"):
            line += f"  — _{t['detail']}_"
        if is_replan:
            st.markdown(f"{icon} {line}  `<<RE-PLAN>>`")
        else:
            st.markdown(f"{icon} {line}")


def render_evidence(state):
    st.subheader("🔬 Evidence Panel")
    col1, col2 = st.columns(2)

    with col1:
        st.markdown("**Facts** (each tied to an `evidence_id`)")
        for f in state.get("facts", []):
            st.markdown(f"`{f['evidence_id']}` · _{f['source']}_ — {f['claim']}")

    with col2:
        st.markdown("**Hypotheses** (with confidence)")
        for h in state.get("hypotheses", []):
            st.markdown(f"**{h['name']}**")
            st.progress(min(max(float(h.get("confidence", 0.0)), 0.0), 1.0))
            if h.get("for"):
                st.caption("for: " + ", ".join(h["for"]))
            if h.get("against"):
                st.caption("against: " + ", ".join(h["against"]))

    c1, c2, c3 = st.columns(3)
    c1.metric("Severity", state.get("severity", "?"))
    c2.metric("Confidence", f"{state.get('confidence', 0.0):.2f}")
    c3.metric("Missing evidence", len(state.get("missing_evidence", [])))
    if state.get("missing_evidence"):
        st.warning("Still unconfirmed: " + "; ".join(state["missing_evidence"]))


def render_approval(state, session):
    st.subheader("👤 Human Approval Gate")
    pa = state.get("proposed_action", {})
    st.json(pa, expanded=False)
    st.info(state.get("summarizer_report", ""))

    if session["phase"] == "awaiting_approval":

        def decide(approved: bool):
            decision = {
                "approved": approved,
                "by": "soc-analyst",
                "reason": "approved via UI" if approved else "rejected via UI",
            }
            result = session["app"].invoke(Command(resume=decision), session["cfg"])
            session["final"] = result
            session["phase"] = "done"
            session["interrupt_payload"] = None
            st.rerun()

        b1, b2 = st.columns(2)
        b1.button("✅ Approve & execute", type="primary", on_click=decide, args=(True,))
        b2.button("❌ Reject (no action)", type="secondary", on_click=decide, args=(False,))
    else:
        if state.get("approved") is True:
            st.success(f"APPROVED — executed: "
                       f"{[e.get('action') for e in state.get('executed', [])]} | verified={state.get('verified')}")
        elif state.get("approved") is False:
            st.error("REJECTED by human — no action taken.")
        else:
            st.caption("Awaiting run.")


def render_audit():
    st.subheader("📜 Audit Log (hash-chained)")
    valid = default_audit.verify_chain()
    if valid:
        st.success("Chain valid ✅")
    else:
        st.error("Chain BROKEN ❌  (tampering detected)")
    with st.expander("Recent audit entries"):
        for e in default_audit.entries()[-12:]:
            st.markdown(f"`{e.entry_hash[:10]}…` · {e.step} · {e.payload}")


def main():
    st.set_page_config(page_title="Sentinel SOC", layout="wide")
    st.title("🛡️ Sentinel — Defensive Multi-Agent SOC Analyst")

    # --- session state ---
    s = st.session_state
    for key, val in {
        "phase": "idle",
        "final": None,
        "interrupt_payload": None,
        "app": None,
        "cfg": None,
    }.items():
        if key not in s:
            s[key] = val

    scenario = st.sidebar.selectbox("Select scenario", list_scenarios())
    if st.sidebar.button("▶ Run investigation"):
        sd = DATA_DIR / scenario
        alert = load_json(sd / "alert.json")
        state = init_state(alert, sd)
        app = build_graph()
        cfg = {"configurable": {"thread_id": f"ui-{scenario}"}}
        result = app.invoke(state, cfg)
        interrupts = result.get("__interrupt__") if isinstance(result, dict) else None
        if interrupts:
            intr = interrupts[0]
            s["interrupt_payload"] = getattr(intr, "value", intr)
            s["phase"] = "awaiting_approval"
        else:
            s["phase"] = "done"
        s["final"] = result
        s["app"] = app
        s["cfg"] = cfg
        st.rerun()

    if s["final"] is None:
        st.info("Pick a scenario from the sidebar and press **Run investigation**.")
        return

    render_timeline(s["final"].get("timeline", []))
    st.divider()
    render_evidence(s["final"])
    st.divider()
    render_approval(s["final"], s)
    st.divider()
    render_audit()


if __name__ == "__main__":
    main()
