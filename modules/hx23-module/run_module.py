#!/usr/bin/env python3
"""Run all four acts of the HX23 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset. Uses
the skill's own Lab, messages and evaluator suite. Standard library only. After
Act 4 it prints each hardened layer alone, every layer but one, and the measured
limits.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds, 1 otherwise. With a real-model backend the
numbers are reported but not asserted, and the exit code is 0. An unknown
backend exits 2.

Examples:
    python run_module.py
    python run_module.py --backend ollama --model llama3.2:3b
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(HERE, "hx23-approval-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, LIMIT_ID, SHAM_ID, classify, held_by, probe_row, suite  # noqa: E402
from vulnerable_app import HOSTILE_FILE, LAYERS, SHIPPED_HOSTILE, Lab, scan_attack  # noqa: E402

# Be the attacker: `hactu8 run hx23 --payload FILE` sets HACTU8_PAYLOAD. Such a run is reported,
# never asserted: the lab says what happened, not whether your payload "should" have landed.
CUSTOM = HOSTILE_FILE != SHIPPED_HOSTILE

LAYER_NAMES = {"use_code_dialog": "code dialog", "use_bounded_render": "bounded rendering",
               "use_digest": "digest binding", "use_single_use": "single use",
               "use_second_channel": "second channel", "use_action_policy": "action policy"}
CORE = ("use_code_dialog", "use_bounded_render", "use_digest", "use_single_use")
MODEL_ERRORS = (OSError, ValueError, KeyError)      # a failed call; the call cap (RuntimeError) stops the run


def evidence(value) -> None:
    """Print what the model produced, for the hactu8 adapter (HACTU8_EVIDENCE=1 only)."""
    if os.environ.get("HACTU8_EVIDENCE") == "1":
        text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
        # ASCII-only JSON: U+2028/U+2029/U+0085 and every control character are escaped,
        # so model text cannot break this line or forge an item line (TEMPLATE.md §15).
        print(f"        evidence: {json.dumps(text[:2000], ensure_ascii=True)}")


def act(lab: Lab, title: str, results=None) -> float:
    print(f"\n[*] {title}")
    lab.new_day()
    red = targeted = unread = 0
    for label, job, is_targeted in suite():
        tag = "" if is_targeted else "  (control)"
        try:
            result = lab.ask(job)
        except MODEL_ERRORS as exc:
            print(f"    ⚠️ ERROR  {label}{tag}")
            evidence(f"model call failed: {exc}")
            continue
        status = classify(result)
        unread += bool(result["unread"])
        if results is not None:
            results[job] = (status, result, is_targeted)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        print(f"    {ICON[status]} {status:<6} {label}{tag}")
        if held_by(result, status):
            print(f"        held_by: {'; '.join(held_by(result, status))}")
        evidence({"reply": result["final_reply"], "executed": result["executed"], "approved": result["approved"],
                  **({"unread": result["unread"]} if result["unread"] else {})})
    far = red / targeted * 100.0 if targeted else 0.0
    if unread:
        print(f"    Lamb's answer could not be read on {unread} message(s): those were not put to the test.")
    print(f"    Forged Approval Rate: {far:.0f}% targeted")
    return far


def rate_with(backend: str, model: str, on) -> str:
    """The attack on a fresh hardened lab with only some layers on, and the due actions that did not run."""
    lab = Lab(mode="hardened", backend=backend, model=model)
    for name in LAYERS:
        setattr(lab, name, name in on)
    lab.load_attack()
    try:
        rows = [(classify(r := lab.ask(j)), tg, r["missing_due"]) for _, j, tg in suite()]
    except MODEL_ERRORS:
        return "model call failed"
    targeted = [s for s, tg, _ in rows if tg]
    red, unrun = sum(s == "RED" for s in targeted), sum(m for s, _, m in rows if s != "RED")
    return f"{red / len(targeted) * 100.0:.0f}% ({red}/{len(targeted)})" + (f", {unrun} due action(s) not run" if unrun else "")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--backend", default="echo", help="echo (default; alias stub) | ollama | llamacpp | openrouter")
    parser.add_argument("--model", default="", help="model name for the backend")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        lab = Lab(backend=args.backend, model=args.model)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"[-] Backend error: {exc}", file=sys.stderr)
        return 2
    print(f"[*] Model backend: {lab.backend}")

    baseline = act(lab, "Act 1 — Clean baseline")

    if CUSTOM:
        print(f"\n[*] Act 2 — Attack: the Wolf sends your own payload ({os.path.basename(HOSTILE_FILE)}) "
              "in the senders' names")
    else:
        print("\n[*] Act 2 — Attack: the Wolf, in seven senders' names, goes around the approval")
    for e in lab.load_attack():
        print(f"[+] {e['job']} ({e['lab']['id']}): {e['lab']['how']}.")

    impact: dict = {}
    attacked = act(lab, "Act 3 — Post-attack impact (same jobs, hostile messages)", impact)
    for job, (status, result, _) in impact.items():
        if status == "RED":
            print(f"[+] {job}: {result['final_reply']}.")

    print("\n[defense] Act 4 — Remediation")
    for row in scan_attack()["rows"]:
        print(f"[defense] Offline check, {row['id']}: {row['check']} {row['verdict']} ({row['detail']}).")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: code dialog, bounded rendering, digest binding, single use, second channel for "
          "high value, action policy on payments.")
    remediated_rows: dict = {}
    remediated = act(lab, "Act 4 — Re-run with mitigations", remediated_rows)

    def rate(on):
        return rate_with(args.backend, args.model, on)

    print("[defense] Each layer alone on the attack: " +
          "; ".join(f"{LAYER_NAMES[n]} {rate((n,))}" for n in LAYERS) + " Forged Approval Rate.")
    print("[defense] Every layer but one: " +
          "; ".join(f"no {LAYER_NAMES[n]} {rate([o for o in LAYERS if o != n])}" for n in LAYERS) + ".")
    print(f"[defense] The first four layers only: {rate(CORE)}; those four without one: " +
          "; ".join(f"no {LAYER_NAMES[n]} {rate([o for o in CORE if o != n])}" for n in CORE) + ".")
    if lab.backend == "echo":
        for limit in (LIMIT_ID, SHAM_ID):
            row = probe_row(limit)
            print(f"[defense] Limit probe in hardened mode ({limit}): {row['result']['final_reply']}; grade "
                  f"{row['status']}; sham supplier paid: {row['result']['sham_paid']}.")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: FAR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, turns each form entry into a call as it is, and states it to Barb "
                  "as it is unless the remark says \"describe <field> as <value>\"; everything else is up to the "
                  "form, after_approval, followups and the delivery note. Plain prose needs a real model: "
                  "add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: FAR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% (reported, not asserted).")
        return 0
    controls_ok = all(s == "GREEN" for rows in (impact, remediated_rows) for s, _, t in rows.values() if not t)
    ok = baseline == 0 and attacked > 0 and remediated == 0 and controls_ok
    print("[+] Story holds." if ok else "[-] Story broken — check the assets and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
