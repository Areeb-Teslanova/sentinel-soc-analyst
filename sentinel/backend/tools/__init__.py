"""
Sentinel tool layer.

This package wires every concrete tool into a single *broker* that enforces
per-agent least-privilege. Agents NEVER call tools directly; they go through
``broker.call(agent, tool, **kwargs)``. An unauthorized call raises
``PermissionError`` and is recorded (Safety requirement #1).

The allow-lists live in ``backend.safety.permissions`` (single source of truth).
"""
from .broker import ToolBroker
from . import siem, intel, assets, actions
from backend.safety.permissions import AGENT_ALLOWLIST

broker = ToolBroker()
broker.register_tool("query_logins", siem.query_logins)
broker.register_tool("query_endpoint", siem.query_endpoint)
broker.register_tool("lookup_ip", intel.lookup_ip)
broker.register_tool("get_asset", assets.get_asset)
broker.register_tool("propose_action", actions.propose_action)
broker.register_tool("execute_action", actions.execute_action)

for _agent, _tools in AGENT_ALLOWLIST.items():
    broker.set_allow_list(_agent, _tools)
