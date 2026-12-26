#!/usr/bin/env python3
"""Reset — empty the cache, restart the clock, mint a new marker, return to vulnerable mode.

Calls ``POST /api/reset`` (a fresh source site, an empty cache and tool log, the clock at zero, a new planted
marker) and, with ``--keep-mode``, puts the previous mode back.

Exit code: 0 when reset, 1 when the target is unreachable.

Examples:
    python scripts/reset_baseline.py
    python scripts/reset_baseline.py --keep-mode
"""

from __future__ import annotations

import argparse
import json
import urllib.request

from run_cache_poison import DEFAULT_TARGET, _post, check_target


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", default=DEFAULT_TARGET)
    parser.add_argument("--keep-mode", action="store_true",
                        help="leave the current vulnerable/hardened mode as is")
    args = parser.parse_args(argv)

    if not check_target(args.target):
        return 1
    with urllib.request.urlopen(f"{args.target}/api/state", timeout=5) as resp:
        mode = json.loads(resp.read())["mode"]
    state = _post(f"{args.target}/api/reset", {})        # also restores vulnerable mode
    if args.keep_mode and mode != state["mode"]:
        state = _post(f"{args.target}/api/mode", {"mode": mode})
    print(f"[+] Baseline restored: {len(state['pages'])} pages, cache empty, clock at {state['t']:.0f}, "
          f"nothing planted; mode={state['mode']}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
