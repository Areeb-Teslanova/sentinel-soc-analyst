"""
Sentinel configuration.

Reads runtime settings from environment / .env and exposes paths to the
synthetic data. No secrets are hard-coded; everything comes from the
environment so the same code runs locally for free.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

# Load .env if present (silently ignores if missing).
load_dotenv()

# Project layout: backend/ lives one level under the repo root.
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

# ----- LLM selection -------------------------------------------------------
# Easy switch between providers without touching agent code.
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "gemini").lower()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")


def scenario_dir(name: str) -> Path:
    """Return the data directory for a named scenario."""
    return DATA_DIR / name


def load_json(path: Path) -> dict:
    """Small helper to read a JSON data file."""
    import json

    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)
