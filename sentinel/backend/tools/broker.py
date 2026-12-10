"""
Tool broker: enforces least-privilege per agent (Safety requirement #1).

Agents call tools through ``ToolBroker.call(agent, tool, **kwargs)``. The broker
checks the agent's allow-list BEFORE invoking the tool. Any out-of-policy call
raises ``PermissionError`` and is recorded (so the audit layer can pick it up
later). Unauthorised calls never reach the underlying tool.
"""
import logging
import time
from typing import Callable, Dict, List, Set

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("sentinel.broker")


class ToolBroker:
    def __init__(self) -> None:
        self._tools: Dict[str, Callable] = {}
        self._allowed: Dict[str, Set[str]] = {}
        self._violations: List[dict] = []

    def register_tool(self, name: str, fn: Callable) -> None:
        self._tools[name] = fn

    def set_allow_list(self, agent: str, tools: List[str]) -> None:
        self._allowed[agent] = set(tools)

    def allow_list(self, agent: str) -> Set[str]:
        return set(self._allowed.get(agent, set()))

    def violations(self) -> List[dict]:
        return list(self._violations)

    def call(self, agent: str, tool: str, **kwargs):
        """Invoke ``tool`` on behalf of ``agent`` if allowed."""
        allowed = self._allowed.get(agent, set())
        if tool not in allowed:
            msg = (
                f"UNAUTHORIZED tool call blocked: agent='{agent}' "
                f"tool='{tool}' (allowed={sorted(allowed)})"
            )
            logger.warning(msg)
            self._violations.append(
                {"agent": agent, "tool": tool, "time": time.time(), "error": msg}
            )
            raise PermissionError(msg)

        fn = self._tools[tool]
        return fn(**kwargs)
