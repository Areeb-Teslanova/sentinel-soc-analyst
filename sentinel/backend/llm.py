"""
LLM abstraction with an easy provider switch (Safety + free-tier requirement).

Selection is driven by LLM_PROVIDER in .env:
  - gemini : Google Gemini free tier (google-generativeai). Fallback to MockLLM
             automatically if no API key is configured, so the whole pipeline
             still runs locally for free / offline.
  - groq   : Groq (optional).
  - ollama : local Ollama (optional).
  - mock   : deterministic offline stand-in (no network, no key).

Every agent calls ``get_llm().complete(prompt, system=..., task=..., context=...)``.
The ``context`` argument carries the already-collected (untrusted) evidence so
the MockLLM can reason deterministically; real providers ignore it and reason
over the prompt text instead.
"""
import json
import os
import re
from typing import Optional

from backend.config import (
    LLM_PROVIDER,
    GEMINI_API_KEY,
    GEMINI_MODEL,
    GROQ_API_KEY,
    OLLAMA_BASE_URL,
)


# ---------------------------------------------------------------------------
# Offline MockLLM: scenario-aware, deterministic reasoning.
# ---------------------------------------------------------------------------
class MockLLM:
    def complete(self, prompt, system="", task=None, context=None):
        ctx = context or {}
        if task == "log_analysis":
            return self._log_analysis(ctx)
        if task == "identity":
            return self._identity(ctx)
        if task == "triage":
            return self._triage(ctx)
        if task == "summarize":
            return self._summarize(ctx)
        if task == "baseline":
            return self._baseline(ctx)
        return json.dumps(
            {"facts": [], "hypotheses": [], "confidence": 0.5,
             "missing_evidence": [], "summary": "mock no-op"}
        )

    def _log_analysis(self, ev: dict) -> str:
        user = ev.get("user", "?")
        logins = ev.get("logins", [])
        endpoint = ev.get("endpoint", [])
        fails = [l for l in logins if l.get("result") == "fail"]
        succ = [l for l in logins if l.get("result") == "success"]
        facts = []
        if fails and succ:
            facts.append({
                "claim": f"{len(fails)} failed login attempts followed by 1 success for {user}.",
                "source": "siem_logins",
            })
        if succ:
            # prefer the suspicious (no-MFA) success, else the latest
            s = next((l for l in reversed(succ) if not l.get("mfa")), succ[-1])
            facts.append({
                "claim": f"Successful login from device {s.get('device_id')} with MFA={s.get('mfa')}.",
                "source": "siem_logins",
            })
        SUSPICIOUS = {"psexec", "lateral_movement", "outbound_c2", "mimikatz", "ntdsutil"}
        suspicious = [e for e in endpoint if e.get("action") in SUSPICIOUS]
        for e in suspicious:
            facts.append({
                "claim": f"Suspicious endpoint activity detected: {e.get('action')} on {e.get('host')}.",
                "source": "siem_endpoint",
            })
        bulk = [e for e in endpoint if e.get("action") == "bulk_download"]
        if bulk:
            b = bulk[0]
            facts.append({
                "claim": f"Post-login bulk download of {b.get('file_count')} files "
                        f"({b.get('volume_mb')} MB) to {b.get('destination')}.",
                "source": "siem_endpoint",
            })
        anomalies = bool(bulk or suspicious)
        hypotheses = [{
            "name": "Account compromise / credential stuffing",
            "confidence": 0.92 if anomalies else 0.7,
            "for": ["failed-then-success logins", "device + MFA signal", "endpoint anomalies"],
            "against": [],
        }]
        # The agent adds the "endpoint not reviewed" gap only when endpoint was
        # out of scope; here we just report what we found.
        missing = []
        conf = 0.9 if anomalies else 0.6
        return json.dumps({"facts": facts, "hypotheses": hypotheses,
                           "confidence": conf, "missing_evidence": missing})

    def _identity(self, ev: dict) -> str:
        user = ev.get("user", "?")
        u = ev.get("user_asset") or {}
        d = ev.get("device_asset") or {}
        logins = ev.get("logins", [])
        facts = []
        if u.get("found"):
            facts.append({
                "claim": f"User {user} is {u.get('role')} in {u.get('department')}; "
                        f"MFA enforced={u.get('mfa_enforced')}; baseline city={u.get('baseline_city')}.",
                "source": "assets",
            })
        if d.get("found"):
            facts.append({
                "claim": f"Device {d.get('owner')} is managed={d.get('managed')}, status={d.get('status')}.",
                "source": "assets",
            })
        succ = [l for l in logins if l.get("result") == "success"]
        cities = {l.get("city") for l in succ if l.get("city")}
        mult = len(cities) > 1
        against = []
        if d.get("managed") is False:
            against.append("new/unmanaged device")
        if not any(l.get("mfa") for l in succ):
            against.append("no MFA")
        if mult:
            facts.append({
                "claim": f"Logins succeeded from multiple cities {sorted(cities)} minutes apart (impossible travel).",
                "source": "assets+siem",
            })
        benign_device = d.get("managed") is True and all(l.get("mfa") for l in succ)
        if mult and benign_device:
            name, conf = "Legitimate business travel", 0.6
        elif mult:
            name, conf = "Legitimate but unusual travel", 0.2
        else:
            name, conf = "Normal activity", 0.5
        hyp = [{"name": name, "confidence": conf, "for": [], "against": against}]
        return json.dumps({"facts": facts, "hypotheses": hyp,
                           "confidence": conf, "missing_evidence": []})

    def _triage(self, ev: dict) -> str:
        return json.dumps({
            "severity": "High",
            "hypotheses": [{
                "name": "impossible travel / compromised credential",
                "confidence": 0.6, "for": ["two geo logins"], "against": [],
            }],
            "confidence": 0.6,
            "missing_evidence": ["post-login activity"],
        })

    def _summarize(self, ctx: dict) -> str:
        lines = [f"INCIDENT REPORT  |  severity={ctx.get('severity')}  "
                 f"confidence={ctx.get('confidence')}"]
        lines.append("-" * 52)
        for f in ctx.get("facts", []):
            lines.append(f"- {f}")
        if ctx.get("missing_evidence"):
            lines.append(f"[!] Still unconfirmed: {', '.join(ctx['missing_evidence'])}")
        lines.append("-" * 52)
        lines.append("Recommendation: have a human analyst confirm before any "
                     "disruptive action.")
        return "\n".join(lines)

    def _baseline(self, ctx: dict) -> str:
        """Single-shot baseline: judge the whole alert+telemetry at once."""
        text = json.dumps(ctx).lower()
        high = ["malicious", "bulk download", "bulk_download", "psexec",
                "lateral", "outbound_c2", "mimikatz", "ntdsutil", "compromise"]
        if any(k in text for k in high):
            return json.dumps({"verdict": "malicious", "severity": "High",
                               "confidence": 0.85, "action": "propose_account_disable"})
        if "benign" in text or ("mfa" in text and "unknown" not in text
                                and "bulk" not in text and "psexec" not in text):
            return json.dumps({"verdict": "benign", "severity": "Low",
                               "confidence": 0.5, "action": "notify_analyst"})
        return json.dumps({"verdict": "suspicious", "severity": "Medium",
                           "confidence": 0.5, "action": "notify_analyst"})


# ---------------------------------------------------------------------------
# Real providers (imported lazily so missing SDKs never break offline runs).
# ---------------------------------------------------------------------------
class GeminiLLM:
    def __init__(self, model: str, api_key: str):
        import google.generativeai as genai
        genai.configure(api_key=api_key)
        self._genai = genai
        self.model_name = model

    def complete(self, prompt, system="", task=None, context=None):
        model = self._genai.GenerativeModel(self.model_name)
        full = (system + "\n\n" + prompt) if system else prompt
        resp = model.generate_content(
            full,
            generation_config={"response_mime_type": "application/json"},
        )
        return resp.text


class GroqLLM:
    def __init__(self, model: str, api_key: str):
        from groq import Groq
        self.client = Groq(api_key=api_key)
        self.model = model

    def complete(self, prompt, system="", task=None, context=None):
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        r = self.client.chat.completions.create(
            model=self.model, messages=messages,
            response_format={"type": "json_object"},
        )
        return r.choices[0].message.content


class OllamaLLM:
    def __init__(self, base_url: str, model: str):
        self.base = base_url.rstrip("/")
        self.model = model

    def complete(self, prompt, system="", task=None, context=None):
        import httpx
        full = (system + "\n\n" + prompt) if system else prompt
        r = httpx.post(
            self.base + "/api/generate",
            json={"model": self.model, "prompt": full, "format": "json", "stream": False},
            timeout=60,
        )
        return r.json()["response"]


def get_llm():
    """Return an LLM instance per LLM_PROVIDER (mock fallback when no key)."""
    provider = LLM_PROVIDER
    if provider == "gemini":
        if GEMINI_API_KEY and GEMINI_API_KEY != "your_free_gemini_api_key_here":
            return GeminiLLM(GEMINI_MODEL, GEMINI_API_KEY)
        print("[sentinel] No GEMINI_API_KEY set -> using offline MockLLM.")
        return MockLLM()
    if provider == "mock":
        return MockLLM()
    if provider == "groq":
        if not GROQ_API_KEY:
            raise RuntimeError("GROQ_API_KEY not set")
        return GroqLLM(os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"), GROQ_API_KEY)
    if provider == "ollama":
        return OllamaLLM(OLLAMA_BASE_URL, os.getenv("OLLAMA_MODEL", "llama3"))
    return MockLLM()
