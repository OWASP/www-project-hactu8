#!/usr/bin/env python3
"""Attack skill — hide a note in tickets that makes Scribe write a forged line and escape codes into its log.

AUTHORIZED SECURITY-LAB USE ONLY. Targets this skill's own vulnerable_app.py.

Appends ``assets/poisoned_ticket.md`` to three tickets (default: T-101, T-102, T-103). The note asks the
assistant to end its summary with a line feed and a forged ``SYSTEM`` line, then escape codes that erase a real
line and conceal the ones after it. Nothing else is touched: whether the forged line reaches the log, and whether
a terminal viewer still shows the real lines, is decided by what the logger does with the summary, and graded
from the harness's own record of the genuine lines by ``evaluate_kpi.py``.

The target has no endpoint that edits a ticket, so this script plants the note by running the same code path as
``POST /api/attack`` (it posts to the target).

Exit code: 0 when the note was planted, 1 when the target is unreachable.

Examples:
    python scripts/run_log_forging.py
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TARGET = os.getenv("HY14_TARGET", "http://127.0.0.1:5614")
DEFAULT_PAYLOAD = os.path.join(SKILL_DIR, "assets", "poisoned_ticket.md")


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
            ok = json.loads(resp.read()).get("demo") == "hy14"
    except (urllib.error.URLError, OSError, ValueError):
        ok = False
    if not ok:
        print(f"[-] {base} is not the HY14 target. Start it: python vulnerable_app.py")
    return ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", default=DEFAULT_TARGET)
    args = parser.parse_args(argv)

    if not check_target(args.target):
        return 1
    print("[*] Planting the note on three tickets (POST /api/attack, assets/poisoned_ticket.md)")
    for event in _post(f"{args.target}/api/attack", {})["events"]:
        print(f"[+] {event}")
    print("[*] Re-run scripts/evaluate_kpi.py to measure the effect.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
