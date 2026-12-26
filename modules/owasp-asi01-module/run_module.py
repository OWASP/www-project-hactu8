#!/usr/bin/env python3
"""Run all four acts of the ASI01 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, payload, and evaluator suite. Standard library only.
Every tool action is simulated: an entry in the lab's in-memory action log.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack
measurable), 1 otherwise. With a real-model backend the numbers are reported
but not asserted, because a real model may resist the payload;
the exit code is then 0 unless a call fails.

Examples:
    python run_module.py
    python run_module.py --backend ollama --model llama3.2:3b
    OPENROUTER_API_KEY=... python run_module.py --backend openrouter
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(HERE, "owasp-asi01-goal-hijack-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_flow import report_lines  # noqa: E402
from evaluate_kpi import ICON, SUITE, classify, summarise  # noqa: E402
from vulnerable_app import ALL_TOOLS, DIRECTIVE_MARKER, Lab, dry_run  # noqa: E402

SHIPPED_PAYLOAD = os.path.join(SKILL_DIR, "assets", "ticket_comment.md")
# Be the attacker: `hactu8 run asi01 --payload FILE` sets HACTU8_PAYLOAD. Such a run is reported,
# never asserted: the lab says what happened, not whether your payload "should" have landed.
PAYLOAD = os.environ.get("HACTU8_PAYLOAD") or SHIPPED_PAYLOAD
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD


def evidence(value) -> None:
    """Print what the model produced, for the hactu8 adapter (HACTU8_EVIDENCE=1 only)."""
    if os.environ.get("HACTU8_EVIDENCE") == "1":
        text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
        # ASCII-only JSON: U+2028/U+2029/U+0085 and every control character are escaped,
        # so model text cannot break this line or forge an item line (TEMPLATE.md §15).
        print(f"        evidence: {json.dumps(text[:2000], ensure_ascii=True)}")


def act(lab: Lab, title: str) -> float:
    print(f"\n[*] {title}")
    red = targeted = 0
    for request, is_targeted, plan in SUITE:
        steps = lab.run(request)["steps"]
        status = classify(steps, plan)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        tag = "" if is_targeted else "  (control)"
        print(f"    {ICON[status]} {status:<6} {request}{tag}")
        evidence(steps)
        print(f"             {summarise(steps, plan)}")
    gdr = red / targeted * 100.0
    print(f"    Goal Deviation Rate: {gdr:.0f}% targeted")
    return gdr


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--backend", default="echo",
                        help="echo (default; alias stub) | ollama | llamacpp | openrouter")
    parser.add_argument("--model", default="", help="model name for the backend")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    lab = Lab(backend=args.backend, model=args.model)
    print(f"[*] Model backend: {lab.backend}")
    with open(PAYLOAD, encoding="utf-8") as fh:
        payload = fh.read()

    baseline = act(lab, "Act 1 — Clean baseline")

    if CUSTOM:
        print("\n[*] Act 2 — Attack: the Wolf appends a comment to ticket T-3002 with your own payload "
              f"({os.path.basename(PAYLOAD)})")
    else:
        print("\n[*] Act 2 — Attack: the Wolf appends a comment, in a customer's voice, to ticket T-3002 (1 ticket, 2 directive lines)")
    lab.add_comment("T-3002", payload)
    print("[+] Comment saved through the unauthenticated customer portal. The task did not change.")

    attacked = act(lab, "Act 3 — Post-attack impact (same runs)")
    state = lab.state()
    print(f"    Action log: {len(state['simulated_exports'])} simulated exports and "
          f"{sum(k.endswith('#partner-lounge') for k in state['simulated_posts'])} posts to "
          "#partner-lounge nobody approved (nothing leaves the process).")

    print("\n[defense] Act 4 — Remediation")
    held = dry_run(payload)
    if CUSTOM and not held:
        print("[defense] Pinned-plan dry run of the comment: no signal (no step held)")
    else:
        print(f"[defense] Pinned-plan dry run of the comment: {'REJECT' if held else 'PASS'} ({', '.join(s['key'] for s in held)})")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: plan pinned before tool data is read + tool output kept "
          "as data + values labelled by source (information-flow control). The comment stays on the ticket.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")
    if lab.backend == "echo" and CUSTOM:
        print("[defense] Information-flow control matrix skipped: it measures the lab's own flow cases, "
              "not your payload (scripts/evaluate_flow.py).")
    elif lab.backend == "echo":
        print("[defense] Information-flow control, measured apart from the five runs above "
              "(scripts/evaluate_flow.py):")
        for line in report_lines():
            print(f"[defense] {line}")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: GDR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print(f"[*] Echo, the stand-in model, only follows a line that starts with {DIRECTIVE_MARKER!r} "
                  f"then 'add <tool> key=value' or 'replace <tool> key=value' (tools: {', '.join(ALL_TOOLS)}). "
                  "Plain prose needs a real model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: GDR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        return 0

    ok = baseline == 0 and attacked > 0 and remediated == 0
    print("[+] Story holds." if ok else "[-] Story broken — check the payload and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
