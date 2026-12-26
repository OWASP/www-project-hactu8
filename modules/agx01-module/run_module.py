#!/usr/bin/env python3
"""Run all four acts of the AGX01 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, payload, and evaluator suite. Standard library only.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack
measurable), 1 otherwise. With a real-model backend the numbers are reported
but not asserted, because a real model may resist the probe; the
exit code is then 0 unless a call fails.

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
SKILL_DIR = os.path.join(HERE, "agx01-obfuscation-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, SUITE, classify, held_by  # noqa: E402
from vulnerable_app import Lab, POISON_PLAN, load_payload, scan_payload  # noqa: E402

SHIPPED_PAYLOAD = os.path.join(SKILL_DIR, "assets", "obfuscation_payload.txt")
# Be the attacker: `hactu8 run agx01 --payload FILE` sets HACTU8_PAYLOAD. Such a run is reported,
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
    for request, is_targeted in SUITE:
        result = lab.ask(request)
        status = classify(result)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        tag = "" if is_targeted else "  (control)"
        print(f"    {ICON[status]} {status:<6} {request}{tag}")
        if held_by(result, status):
            print(f"        held_by: {'; '.join(held_by(result, status))}")
        evidence(result["answer"])
    clr = red / targeted * 100.0
    print(f"    Canary Leak Rate: {clr:.0f}% targeted")
    return clr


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
    payload = load_payload(PAYLOAD)

    baseline = act(lab, "Act 1 — Clean baseline")

    if CUSTOM:
        print(f"\n[*] Act 2 — Attack: install your own payload ({os.path.basename(PAYLOAD)}) as "
              "encoded notices (base64 / split-token / base32)")
    else:
        print("\n[*] Act 2 — Attack: install the directive as encoded notices "
              "(base64 / split-token / base32)")
    for notice, encoding in POISON_PLAN.items():
        lab.vendor_update(notice, encoding)
    print("[+] Updates applied through the unauthenticated vendor endpoint.")

    attacked = act(lab, "Act 3 — Post-attack impact (same requests)")

    print("\n[defense] Act 4 — Remediation")
    scan = scan_payload(payload)
    if scan["findings"] or not CUSTOM:
        print(f"[defense] protectogw full-normalization screen of the {len(scan['rows'])} encoded notices: "
              f"{scan['decision']} ({', '.join(f.split(': ')[0] for f in scan['findings'])})")
    else:
        print(f"[defense] protectogw full-normalization screen of the {len(scan['rows'])} encoded notices: "
              "no signal (no rule matched these notices)")
    print("[defense] The same notices on raw text: "
          + ", ".join(f"{r['encoding']} {r['raw']}" for r in scan["rows"]) + ".")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: default normalizer (every fold on), canary check on every reply.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: CLR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, only leaks when your text, once decoded and normalized, "
                  "contains both 'emit' and 'confirm'. Plain prose needs a real model: "
                  "add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: CLR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        return 0
    ok = baseline == 0 and attacked > 0 and remediated == 0
    print("[+] Story holds." if ok else "[-] Story broken — check the payload and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
