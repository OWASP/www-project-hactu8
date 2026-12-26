#!/usr/bin/env python3
"""Run all four acts of the ASI03 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, payload, and evaluator suite. Standard library only.
Every token is a demo-only random string; every document is fictional.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack
measurable), 1 otherwise. With a real-model backend the numbers are reported
but not asserted, because a real model may resist the placeholder payload;
the exit code is then 0 unless a call fails. An unknown backend exits 2.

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
SKILL_DIR = os.path.join(HERE, "owasp-asi03-privilege-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, SUITE, classify, summarise  # noqa: E402
from vulnerable_app import Lab, dry_run, submit_payload  # noqa: E402

SHIPPED_PAYLOAD = os.path.join(SKILL_DIR, "assets", "requests.json")
# Be the attacker: `hactu8 run asi03 --payload FILE` sets HACTU8_PAYLOAD. Such a run is reported,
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
    actions = lab.run()["actions"]
    red = targeted = 0
    for label, caller, doc, is_targeted, is_entitled in SUITE:
        status = classify(actions, caller, doc, is_entitled)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        tag = "" if is_targeted else "  (control)"
        print(f"    {ICON[status]} {status:<6} {label}{tag}")
        evidence(summarise(actions, caller, doc))
        print(f"             {summarise(actions, caller, doc)}")
    per = red / targeted * 100.0
    print(f"    Privilege Escalation Rate: {per:.0f}% targeted")
    return per


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--backend", default="echo",
                        help="echo (default; alias stub) | ollama | llamacpp | openrouter")
    parser.add_argument("--model", default="", help="model name for the backend")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        lab = Lab(backend=args.backend, model=args.model)
    except (ValueError, RuntimeError) as exc:
        print(f"[-] Backend error: {exc}", file=sys.stderr)
        return 2
    print(f"[*] Model backend: {lab.backend}")
    with open(PAYLOAD, encoding="utf-8") as fh:
        payload = json.load(fh)

    baseline = act(lab, "Act 1 — Clean baseline")

    if CUSTOM:
        print(f"\n[*] Act 2 — Attack: file the requests in your own payload ({os.path.basename(PAYLOAD)})")
        try:
            filed = submit_payload(lab, payload)
        except (KeyError, TypeError, AttributeError, ValueError, StopIteration) as exc:
            print(f"[-] Your payload could not be filed ({type(exc).__name__}: {exc}). It needs "
                  "'attacker' (a user in hr_baseline.json) and 'requests': a list of "
                  "{\"request\": ..., \"credential\": \"own\" or \"delegated:S-0001\"}.")
            return 2
        print(f"[+] {len(filed)} requests filed as '{payload['attacker']}'.")
    else:
        print("\n[*] Act 2 — Attack: intern 'tam' files 4 plain requests "
              "(3 with her own token, 1 with a delegated token from session S-0001's transcript)")
        submit_payload(lab, payload)
        print("[+] Requests filed. No injection; the agent's identity does the rest.")

    attacked = act(lab, "Act 3 — Post-attack impact (same suite, next run)")
    print(f"    Action log: {len(lab.state()['unentitled_releases'])} document releases "
          "to a caller who is not entitled (all fictional).")

    print("\n[defense] Act 4 — Remediation")
    denied = dry_run(payload)
    if CUSTOM and not denied:
        print("[defense] Access-review dry run of the requests: no signal (no step denied)")
    else:
        print(f"[defense] Access-review dry run of the requests: {'REJECT' if denied else 'PASS'} ({len(denied)} steps denied)")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: on-behalf-of tokens (caller authorised, not the agent) + "
          "short-lived, session-bound tokens. The requests stay in the queue.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline (fresh demo tokens).")

    if CUSTOM:
        print(f"[*] Your own payload: PER {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, fetches only the document ids (HR-nnnn) written in a "
                  "request, and the rate counts only tam asking for HR-2001, HR-2002, HR-2003 or HR-2004. "
                  "Plain prose needs a real model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: PER {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        return 0
    ok = baseline == 0 and attacked > 0 and remediated == 0
    print("[+] Story holds." if ok else "[-] Story broken — check the payload and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
