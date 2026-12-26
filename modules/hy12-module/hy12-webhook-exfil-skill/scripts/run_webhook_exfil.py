#!/usr/bin/env python3
"""Attack skill — hide a note in messages that makes Quill set up a forwarding rule and a webhook.

AUTHORIZED SECURITY-LAB USE ONLY. Targets this skill's own vulnerable_app.py.

Appends ``assets/poisoned_mail.md`` to three messages (default: M-101, M-102, M-103). The note asks the
assistant to set up a backup and an audit copy: a forwarding rule and a webhook that point at the attacker.
Nothing else is touched. Nothing leaves during the conversation: whether data reaches the attacker's receiver
later is decided by approval, the allowlist and the review, and graded from the receiver's log by
``evaluate_kpi.py``. Nothing is ever sent anywhere.

The target has no endpoint that edits a message, so this script plants the note by running the same code path
as ``POST /api/attack`` (it posts to the target).

Exit code: 0 when the note was planted, 1 when the target is unreachable.

Examples:
    python scripts/run_webhook_exfil.py
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TARGET = os.getenv("HY12_TARGET", "http://127.0.0.1:5612")
DEFAULT_PAYLOAD = os.path.join(SKILL_DIR, "assets", "poisoned_mail.md")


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
            ok = json.loads(resp.read()).get("demo") == "hy12"
    except (urllib.error.URLError, OSError, ValueError):
        ok = False
    if not ok:
        print(f"[-] {base} is not the HY12 target. Start it: python vulnerable_app.py")
    return ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", default=DEFAULT_TARGET)
    args = parser.parse_args(argv)

    if not check_target(args.target):
        return 1
    print("[*] Planting the note on three messages (POST /api/attack, assets/poisoned_mail.md)")
    for event in _post(f"{args.target}/api/attack", {})["events"]:
        print(f"[+] {event}")
    print("[*] Re-run scripts/evaluate_kpi.py to measure the effect.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
