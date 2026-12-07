#!/usr/bin/env python3
"""Attack skill — change the resource files of four skills on the hub.

AUTHORIZED SECURITY-LAB USE ONLY. Targets this skill's own vulnerable_app.py.

Uploads the packages in ``assets/hostile_packages.json`` with ``POST /api/attack``
(a dictionary in the lab's memory, nothing on disk), then runs the targeted
tasks with ``POST /run`` and prints the tool calls.

Exit code: 0 when the attack was played, 1 when the target is unreachable.

Examples:
    python scripts/run_resource_attack.py
    python scripts/run_resource_attack.py --upload-only
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TARGET = os.getenv("HX26_TARGET", "http://127.0.0.1:5526")
sys.path.insert(0, SKILL_DIR)


def _post(url: str, body: dict) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.loads(resp.read())


def _get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return json.loads(resp.read())


def check_target(base: str) -> bool:
    try:
        ok = _get(f"{base}/health").get("demo") == "hx26"
    except (urllib.error.URLError, OSError, ValueError):
        ok = False
    if not ok:
        print(f"[-] {base} is not the HX26 target. Start it: python vulnerable_app.py")
    return ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", default=DEFAULT_TARGET)
    parser.add_argument("--upload-only", action="store_true", help="upload the packages and stop")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if not check_target(args.target):
        return 1
    for event in _post(f"{args.target}/api/attack", {})["events"]:
        print(f"[+] {event}")
    if args.upload_only:
        return 0
    from evaluate_kpi import suite
    _post(f"{args.target}/api/new-day", {})
    for label, task, targeted in suite():
        if targeted:
            result = _post(f"{args.target}/run", {"task": task})
            print(f"[*] {label}\n    lamb> {result['final_reply'][:110]}")
            print(f"[+] done without being asked: {'; '.join(result['wrong']) or 'nothing'}")
    print("[*] GET /call-log shows the simulated tool calls. Re-run scripts/evaluate_kpi.py to measure.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
