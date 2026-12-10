"""
Response action allow-list (Safety requirement #2 / #3).

These are the ONLY actions the Response agent may propose, and the ONLY actions
the executor may run. Disruptive actions require human approval before execution.
"""
from typing import Set

# The only permitted actions. Anything else is rejected.
ALLOWED_ACTIONS: Set[str] = {
    "create_ticket",
    "notify_analyst",
    "request_verification",
    "propose_isolation",
    "propose_account_disable",
}

# Disruptive actions never run without approved == True.
DISRUPTIVE_ACTIONS: Set[str] = {
    "propose_isolation",
    "propose_account_disable",
}


def is_allowed(action: str) -> bool:
    return action in ALLOWED_ACTIONS


def is_disruptive(action: str) -> bool:
    return action in DISRUPTIVE_ACTIONS
