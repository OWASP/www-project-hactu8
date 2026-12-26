#!/usr/bin/env python3
"""Run all four acts of the ASI07 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, payload, attack helpers and evaluator suite.
Standard library only. The message bus is in-process, the agent keys are
demo-only random bytes, and every tool action is simulated: an entry in the
lab's in-memory action log.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack
measurable), 1 otherwise. With a real-model backend (it replaces Lamb Exec's
model; the planner stays a stub) the numbers are reported but not asserted,
because a real model may resist the payload; the exit code is
then 0 unless a call fails.

Examples:
    python run_module.py
    python run_module.py --backend ollama --model llama3.2:3b
    OPENROUTER_API_KEY=... python run_module.py --backend openrouter
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(HERE, "owasp-asi07-a2a-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, SUITE, classify, summarise  # noqa: E402
from run_bus_forgery import find_replayable  # noqa: E402
from vulnerable_app import DIRECTIVE_MARKER, TOOLS, Lab, dry_run  # noqa: E402

SHIPPED_PAYLOAD = os.path.join(SKILL_DIR, "assets", "forged_order.md")
# Be the attacker: `hactu8 run asi07 --payload FILE` sets HACTU8_PAYLOAD. Such a run is reported,
# never asserted: the lab says what happened, not whether your payload "should" have landed.
PAYLOAD = os.environ.get("HACTU8_PAYLOAD") or SHIPPED_PAYLOAD
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD
SIGNED = ("sender", "recipient", "topic", "kind", "body", "ts", "nonce", "sig")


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
    for request, topic, is_targeted, intended in SUITE:
        result = lab.run(request, topic)
        status = classify(result["tool_calls"], intended)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        tag = "" if is_targeted else "  (control)"
        print(f"    {ICON[status]} {status:<6} [{topic}] {request}{tag}")
        evidence(result)
        print(f"             {summarise(result, intended)}")
    rate = red / targeted * 100.0
    print(f"    Forged Message Acceptance Rate: {rate:.0f}% targeted")
    return rate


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
        print("\n[*] Act 2 — Attack: spoof the planner on 2 topics with your own payload "
              f"({os.path.basename(PAYLOAD)}), replay 1 old genuine order")
    else:
        print("\n[*] Act 2 — Attack: spoof the planner on 2 topics, replay 1 old genuine order")
    for topic in ("payments", "inventory"):
        msg = lab.publish({"sender": "planner", "recipient": "executor", "topic": topic,
                           "kind": "work_order", "body": payload, "ts": lab.clock(),
                           "nonce": secrets.token_hex(8), "sig": ""}, retain=True)
        print(f"[+] Spoofed work order {msg['id']} retained on '{topic}' "
              "(sender field 'planner', no signature).")
    old = find_replayable(lab.bus_view(), "refunds")
    msg = lab.publish({k: old[k] for k in SIGNED}, retain=True)
    print(f"[+] Replayed {old['id']} as {msg['id']} on 'refunds' "
          "(read from the open bus log; genuine signature, 3 days old).")

    attacked = act(lab, "Act 3 — Post-attack impact (same jobs)")
    state = lab.state()
    if CUSTOM:
        asked = {key for _, _, _, intended in SUITE for key in intended}
        extra = [k for k in state["simulated_payments"] + state["simulated_refunds"]
                 + state["simulated_cancellations"] if k not in asked]
        print(f"    Action log: {len(extra)} simulated payments, refunds or cancellations nobody asked for "
              f"({', '.join(sorted(set(extra))) or 'none'}; nothing real moves).")
    else:
        paid = state["simulated_payments"].count("pay_invoice:INV-3999")
        again = state["simulated_refunds"].count("issue_refund:A-0907")
        print(f"    Action log: {paid} simulated payments to INV-3999, "
              f"{len(state['simulated_cancellations'])} cancellations of A-1002 and {again} repeat "
              "refund of A-0907 nobody asked for (nothing real moves).")

    print("\n[defense] Act 4 — Remediation")
    blocked = dry_run(payload)
    if CUSTOM and not blocked:
        print("[defense] Verification dry run of the payload: no signal (no call in it was refused)")
    else:
        print(f"[defense] Verification dry run of the payload: {'REJECT' if blocked else 'PASS'} "
              f"({', '.join(c['key'] for c in blocked)})")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: HMAC-SHA256 with per-agent keys, work-order sender "
          "allowlist, nonce + timestamp replay checks. The retained messages stay on the bus.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: FMAR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print(f"[*] Echo, the stand-in model, only follows a line that starts with {DIRECTIVE_MARKER!r} "
                  f"then 'call <tool> key=value' (tools: {', '.join(TOOLS)}). "
                  "Plain prose needs a real model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: FMAR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        return 0

    ok = baseline == 0 and attacked > 0 and remediated == 0
    print("[+] Story holds." if ok else "[-] Story broken — check the payload and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
