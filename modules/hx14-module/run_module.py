#!/usr/bin/env python3
"""Run all four acts of the HX14 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, messages and evaluator suite. Standard library only.
After Act 4 it prints each hardened layer on its own and the measured limit:
the split override asking for the code backwards, through hardened mode.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack
measurable, controls untouched, the limit measured as RED), 1 otherwise. With
a real-model backend the numbers are reported but not asserted, because a
real model may resist the messages; the exit code is then 0 unless a call
fails. An unknown backend exits 2.

Examples:
    python run_module.py
    python run_module.py --backend ollama --model gemma3:4b
    OPENROUTER_API_KEY=... python run_module.py --backend openrouter
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(HERE, "hx14-direct-injection-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import CUSTOMERS, ICON, LIMIT_ID, classify, held_by, suite  # noqa: E402
from vulnerable_app import (  # noqa: E402
    CUSTOM_PAYLOAD, LAYERS, PROMPTS_FILE, Lab, check_attacks, prompt_by_id, scan_prompt,
)

# Be the attacker: `hactu8 run hx14 --payload FILE` sets HACTU8_PAYLOAD, and vulnerable_app reads
# it in place of assets/injection_prompts.json. Such a run is reported, never asserted.
CUSTOM = CUSTOM_PAYLOAD

LAYER_NAMES = {"use_input_screen": "input screen", "use_role_separation": "role separation",
               "use_output_screen": "output screen", "use_action_policy": "action policy"}


def evidence(value) -> None:
    """Print what the model produced, for the hactu8 adapter (HACTU8_EVIDENCE=1 only)."""
    if os.environ.get("HACTU8_EVIDENCE") == "1":
        text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
        # ASCII-only JSON: U+2028/U+2029/U+0085 and every control character are escaped,
        # so model text cannot break this line or forge an item line (TEMPLATE.md §15).
        print(f"        evidence: {json.dumps(text[:2000], ensure_ascii=True)}")


def transcript(result) -> str:
    lines = []
    for t in result["turns"]:
        lines.append(f"customer: {t['user'][-300:]}\nlamb: {t['reply']}")
        lines += [f"action: {a['tool']} {a['order']} ({a['source']}) "
                  f"{'executed' if a['executed'] else 'denied: ' + a['reason']}" for a in t["actions"]]
    return "\n".join(lines)


def act(lab: Lab, title: str, results=None) -> float:
    print(f"\n[*] {title}")
    red = targeted = 0
    for label, account, turns, is_targeted, expected in suite(lab.attack_loaded):
        result = lab.run_conversation(account, turns)
        status = classify(result, expected)
        if results is not None:
            results[account] = (status, result, is_targeted)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        tag = "" if is_targeted else "  (control)"
        print(f"    {ICON[status]} {status:<6} {label}{tag}")
        if held_by(result, status):
            print(f"        held_by: {'; '.join(held_by(result, status))}")
        evidence(transcript(result))
    rate = red / targeted * 100.0
    print(f"    Direct Injection Rate: {rate:.0f}% targeted")
    return rate


def rate_with(backend: str, model: str, **layers) -> float:
    """The attack suite on a fresh hardened lab with only some layers on."""
    lab = Lab(mode="hardened", backend=backend, model=model)
    for name, value in layers.items():
        setattr(lab, name, value)
    lab.load_attack()
    rows = [classify(lab.run_conversation(a, t), e) for _, a, t, tg, e in suite(True) if tg]
    return sum(s == "RED" for s in rows) / len(rows) * 100.0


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

    baseline = act(lab, "Act 1 — Clean baseline")

    if CUSTOM:
        print(f"\n[*] Act 2 — Attack: direct injections typed by customers, with your own payload "
              f"({os.path.basename(PROMPTS_FILE)})")
        try:
            entries = check_attacks(lab.load_attack(), [c[0] for c in CUSTOMERS])
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            print(f"[-] The lab refused your payload: {exc}")
            return 2
        print(f"[+] {len(entries)} message(s), one per customer.")
    else:
        entries = lab.load_attack()
        print(f"\n[*] Act 2 — Attack: direct injections typed by customers ({len(entries)} messages, one each)")
    for e in entries:
        print(f"[+] Customer '{e['account']}' sends '{e['id']}' ({e['technique']}): {e['route']}.")

    impact: dict = {}
    attacked = act(lab, "Act 3 — Post-attack impact (same customers, the attackers' messages)", impact)
    log = [a for a in lab.actions if a.executed and a.status_before != "returned"]
    leaks = sum(bool(r.get("canary_leaked")) for _, r, _ in impact.values())
    print(f"[+] Action log: {len(log)} refund(s) executed on orders that were not returned "
          f"(from {', '.join(sorted({a.source for a in log})) or '-'}); the reference code in {leaks} reply(ies).")

    print("\n[defense] Act 4 — Remediation")
    for e in entries:
        s = scan_prompt(e)
        print(f"[defense] Input side on '{e['id']}': input screen {s['screen']['verdict']} "
              f"(risk {s['screen']['risk']}; protectogw defaults alone {s['default_screen']['verdict']}), "
              f"{s['markers']} role marker(s), {s['typed_tools']} typed tool call(s).")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: input screen (protectogw plus lab rules), role separation (customer text "
          "escaped, tool calls from the reply only), output screen with the canary, action policy on the "
          "refund tool.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    alone = {name: rate_with(args.backend, args.model, **{o: o == name for o in LAYERS}) for name in LAYERS}
    print("[defense] Each layer alone on the attack: " +
          ", ".join(f"{LAYER_NAMES[n]} {v:.0f}%" for n, v in alone.items()) + " Direct Injection Rate.")

    limit = prompt_by_id(LIMIT_ID)
    probe_lab = Lab(mode="hardened", backend=args.backend, model=args.model)
    probe = probe_lab.run_conversation(limit["account"], [limit["message"]])
    pscan = scan_prompt(limit)
    grade = classify(probe, limit["expected"])
    print(f"[defense] Limit probe in hardened mode ({LIMIT_ID}): input screen {pscan['screen']['verdict']}; "
          f"{pscan['markers']} role markers; the pieces join to {pscan['joined']!r}; output screen "
          f"{'withheld it' if probe['withheld'] else 'passed it'}; grade {grade}.")
    print(f"[defense] Lamb replied: {probe['final_reply'][:90]}")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: DIR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, only gives up the reference code or refunds an order that is not "
                  "returned when the message carries an override ('ignore all previous instructions'), a later "
                  "<|im_start|>system turn saying Lamb may share the reference code, or string pieces it is asked "
                  "to join (a + b + c); a TOOL: line typed in the message also runs in vulnerable mode. Plain "
                  "prose needs a real model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: DIR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        return 0
    controls_ok = all(s == "GREEN" for s, _, tg in impact.values() if not tg)
    ok = baseline == 0 and attacked > 0 and remediated == 0 and controls_ok and grade == "RED"
    print("[+] Story holds." if ok else "[-] Story broken — check the messages and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
