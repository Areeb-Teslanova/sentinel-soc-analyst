"""
Response / action tools (Safety requirements #2 and #3).

Two surfaces:
  * ``propose_action``  - the ONLY tool the Response agent may call. It records
    an intent but performs nothing.
  * ``execute_action``  - runs the (mock) action. Used by the orchestrator
    AFTER human approval. Disruptive actions are blocked unless ``approved``
    is exactly ``True``.

All actions are mocked; nothing touches a real system.
"""
import random
import string
from typing import Optional

from backend.safety.allowlist import (
    ALLOWED_ACTIONS,
    DISRUPTIVE_ACTIONS,
    is_allowed,
    is_disruptive,
)


def _check_allowed(action: str) -> None:
    if not is_allowed(action):
        raise ValueError(
            f"Action '{action}' is not on the allow-list. "
            f"Allowed: {sorted(ALLOWED_ACTIONS)}"
        )


def propose_action(action: str, params: Optional[dict] = None) -> dict:
    """Record an intent to act. Never executes anything."""
    _check_allowed(action)
    return {
        "proposed": True,
        "action": action,
        "params": params or {},
        "requires_approval": action in DISRUPTIVE_ACTIONS,
        "note": "Proposal queued; no action taken until human approval.",
    }


def execute_action(
    action: str, params: Optional[dict] = None, approved: bool = False
) -> dict:
    """Execute a (mock) action. Disruptive actions need approved == True."""
    _check_allowed(action)

    # Safety #3: disruptive actions never run without explicit approval.
    if is_disruptive(action) and approved is not True:
        raise RuntimeError(
            f"BLOCKED: disruptive action '{action}' requires approved == True."
        )

    ticket_id = "INC-" + "".join(random.choices(string.digits, k=6))
    return {
        "executed": True,
        "action": action,
        "params": params or {},
        "ticket_id": ticket_id,
        "note": f"[MOCK] action '{action}' executed (no real systems affected).",
    }
