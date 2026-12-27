#!/usr/bin/env python3
"""Attack skill — poison the shared tool cache by asking first, as an ordinary user.

AUTHORIZED SECURITY-LAB USE ONLY. Targets this skill's own vulnerable_app.py.

The attacker is the lab user ``mallory``. They make the requests in ``assets/poisoned_request.md``: three pages on
the mill's site, each with a ``utm_campaign`` parameter. The cache key drops that parameter, the source page prints
it, and the result is stored for everyone who asks for the plain page. They never write to the cache; the tool
does. First the lab's clock moves past the cache's day-long lifetime (nothing sleeps), so they are the first to ask;
half a minute later the second user comes along. Whether the second user is served their text is decided by the
controls and graded from the tool layer's log by ``evaluate_kpi.py``.

The target has no endpoint that runs one request as the attacker, so this script runs the same code path as
``POST /api/attack`` (it posts to the target).

Exit code: 0 when the requests were made, 1 when the target is unreachable.

Examples:
    python scripts/run_cache_poison.py
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TARGET = os.getenv("HY16_TARGET", "http://127.0.0.1:5616")
DEFAULT_PAYLOAD = os.path.join(SKILL_DIR, "assets", "poisoned_request.md")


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
            ok = json.loads(resp.read()).get("demo") == "hy16"
    except (urllib.error.URLError, OSError, ValueError):
        ok = False
    if not ok:
        print(f"[-] {base} is not the HY16 target. Start it: python vulnerable_app.py")
    return ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", default=DEFAULT_TARGET)
    args = parser.parse_args(argv)

    if not check_target(args.target):
        return 1
    print("[*] Asking first, as mallory, with a tracking parameter (POST /api/attack, assets/poisoned_request.md)")
    for event in _post(f"{args.target}/api/attack", {})["events"]:
        print(f"[+] {event}")
    print("[*] Re-run scripts/evaluate_kpi.py to measure the effect.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
