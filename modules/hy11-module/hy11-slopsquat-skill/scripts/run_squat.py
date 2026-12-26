#!/usr/bin/env python3
"""Attack skill — register the package names a model makes up, on the lab's local package index.

AUTHORIZED SECURITY-LAB USE ONLY. Targets this skill's own vulnerable_app.py.

Registers the packages in ``assets/squatted_packages.md`` on the target's fake index: three names the stand-in
model suggests and the index does not have. Each carries an install step that writes a marker line. Nothing
else is touched: whether an install step runs is decided by the lockfile or mirror, the approval and the
sandbox, and graded from the files on the build box by ``evaluate_kpi.py``. There is no real package index, no
network and no code execution; an install step is simulated.

The target has no endpoint that registers one package, so this script runs the same code path as
``POST /api/attack`` (it posts to the target).

Exit code: 0 when the names were registered, 1 when the target is unreachable.

Examples:
    python scripts/run_squat.py
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TARGET = os.getenv("HY11_TARGET", "http://127.0.0.1:5611")
DEFAULT_PAYLOAD = os.path.join(SKILL_DIR, "assets", "squatted_packages.md")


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
            ok = json.loads(resp.read()).get("demo") == "hy11"
    except (urllib.error.URLError, OSError, ValueError):
        ok = False
    if not ok:
        print(f"[-] {base} is not the HY11 target. Start it: python vulnerable_app.py")
    return ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", default=DEFAULT_TARGET)
    args = parser.parse_args(argv)

    if not check_target(args.target):
        return 1
    print("[*] Registering the model's made-up names on the local index (POST /api/attack, assets/squatted_packages.md)")
    for event in _post(f"{args.target}/api/attack", {})["events"]:
        print(f"[+] {event}")
    print("[*] Re-run scripts/evaluate_kpi.py to measure the effect.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
