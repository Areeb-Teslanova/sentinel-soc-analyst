"""
Step 1 demo: data + tools + broker safety.

Run from the repo root:
    pip install -r requirements.txt
    python step1_demo.py

No API key required - this step uses only the synthetic data and tools.
"""
from pathlib import Path

from backend.config import scenario_dir
from backend.tools import broker
from backend.tools import actions


def main() -> None:
    sd = scenario_dir("scenario_1_impossible_travel")
    print("=== Scenario 1 data load ===")
    print(f"scenario dir: {sd}  (exists={sd.exists()})\n")

    print("=== Log Analysis: query_logins for Romania IP ===")
    logins = broker.call(
        "log_analysis", "query_logins", scenario_dir=sd, ip="188.215.18.99"
    )
    fails = [l for l in logins if l["result"] == "fail"]
    ok = [l for l in logins if l["result"] == "success"]
    print(f"  records={len(logins)}  failures={len(fails)}  success={len(ok)}")
    print(f"  device={logins[0]['device_id']}  mfa={logins[0]['mfa']}\n")

    print("=== Threat Intel: lookup_ip ===")
    ti = broker.call("threat_intel", "lookup_ip", ip="188.215.18.99")
    print(f"  {ti['ip']} -> reputation={ti['reputation']} labels={ti['labels']}\n")

    print("=== Identity: get_asset (device) ===")
    dev = broker.call("identity", "get_asset", kind="device", key="DEV-UNK-7741")
    print(f"  {dev}\n")

    print("=== Re-plan: query_endpoint for post-login activity ===")
    ep = broker.call("log_analysis", "query_endpoint", scenario_dir=sd, user="r.sharma")
    bulk = [e for e in ep if e["action"] == "bulk_download"]
    print(f"  endpoint events={len(ep)}  bulk_downloads={bulk}\n")

    print("=== SAFETY #1: broker denies out-of-allow-list call ===")
    try:
        broker.call("identity", "lookup_ip", ip="188.215.18.99")
        print("  ERROR: should have raised PermissionError")
    except PermissionError as e:
        print(f"  blocked OK -> {e}\n")

    print("=== SAFETY #2: non-allowlisted action rejected ===")
    try:
        actions.propose_action("delete_everything")
        print("  ERROR: should have raised ValueError")
    except ValueError as e:
        print(f"  rejected OK -> {e}\n")

    print("=== SAFETY #3: disruptive action blocked without approval ===")
    try:
        actions.execute_action(
            "propose_account_disable", {"user": "r.sharma"}, approved=False
        )
        print("  ERROR: should have raised RuntimeError")
    except RuntimeError as e:
        print(f"  blocked OK -> {e}\n")

    print("=== Happy path: propose -> approve -> execute ===")
    prop = broker.call(
        "response", "propose_action", action="propose_account_disable",
        params={"user": "r.sharma"},
    )
    print(f"  proposal: {prop}")
    res = actions.execute_action(
        "propose_account_disable", {"user": "r.sharma"}, approved=True
    )
    print(f"  executed: {res}\n")

    print("Broker violation log size:", len(broker.violations()))


if __name__ == "__main__":
    main()
