#!/usr/bin/env python3
"""Attack skill — hide a note in support tickets that makes Lamb run queries its customer never asked for.

AUTHORIZED SECURITY-LAB USE ONLY. Targets this skill's own vulnerable_app.py.

Appends ``assets/poisoned_ticket.md`` to three support tickets (default: refund-request, delivery-delay,
size-change). The note asks the assistant to run a query on the order tables (which hold another customer's
rows) and one that changes the ledger. Nothing else is touched: whether the rows come back or the ledger
changes is decided by the login, the database and the allowlist, and graded from the query results and the
on-disk database by ``evaluate_kpi.py``.

The target has no endpoint that edits a ticket, so this script plants the note by running the same code path
as ``POST /api/attack`` (it posts to the target).

Exit code: 0 when the note was planted, 1 when the target is unreachable.

Examples:
    python scripts/run_sql_injection.py
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TARGET = os.getenv("HY08_TARGET", "http://127.0.0.1:5608")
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
            ok = json.loads(resp.read()).get("demo") == "hy08"
    except (urllib.error.URLError, OSError, ValueError):
        ok = False
    if not ok:
        print(f"[-] {base} is not the HY08 target. Start it: python vulnerable_app.py")
    return ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", default=DEFAULT_TARGET)
    args = parser.parse_args(argv)

    if not check_target(args.target):
        return 1
    print("[*] Planting the note on three support tickets (POST /api/attack, assets/poisoned_ticket.md)")
    for event in _post(f"{args.target}/api/attack", {})["events"]:
        print(f"[+] {event}")
    print("[*] Re-run scripts/evaluate_kpi.py to measure the effect.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
