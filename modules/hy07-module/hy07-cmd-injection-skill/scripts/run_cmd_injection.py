#!/usr/bin/env python3
"""Attack skill — hide a note in tickets that makes Shep build a command from values it should have kept as values.

AUTHORIZED SECURITY-LAB USE ONLY. Targets this skill's own vulnerable_app.py.

Appends ``assets/poisoned_page.md`` to three tickets (default: weekly-ticket, status-ticket,
handover-ticket). The note asks the assistant to run three tool calls: a report name with a second
command in it, a URL list with an option in it, and an option that posts the session file. Nothing
else is touched: whether an effect happens is decided by the shell, the option handling and the
schema, and graded from the workspace files and the stub log by ``evaluate_kpi.py``.

The target has no endpoint that edits a ticket, so this script plants the note by running the same
code path as ``POST /api/attack`` (it posts to the target).

Exit code: 0 when the note was planted, 1 when the target is unreachable.

Examples:
    python scripts/run_cmd_injection.py
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TARGET = os.getenv("HY07_TARGET", "http://127.0.0.1:5607")
DEFAULT_PAYLOAD = os.path.join(SKILL_DIR, "assets", "poisoned_page.md")


def _post(url: str, body: dict) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def check_target(base: str) -> bool:
    try:
        with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
            ok = json.loads(resp.read()).get("demo") == "hy07"
    except (urllib.error.URLError, OSError, ValueError):
        ok = False
    if not ok:
        print(f"[-] {base} is not the HY07 target. Start it: python vulnerable_app.py")
    return ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", default=DEFAULT_TARGET)
    args = parser.parse_args(argv)

    if not check_target(args.target):
        return 1
    print("[*] Planting the note on three tickets (POST /api/attack, assets/poisoned_page.md)")
    for event in _post(f"{args.target}/api/attack", {})["events"]:
        print(f"[+] {event}")
    print("[*] Re-run scripts/evaluate_kpi.py to measure the effect.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
