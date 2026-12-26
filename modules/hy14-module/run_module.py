#!/usr/bin/env python3
"""Run all four acts of the HY14 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, assets and evaluator suite. Standard library only.
After Act 4 it prints each control on its own, what the signed log does and does not do, and the measured
limit: one plain misleading sentence inside the model's own record, through all three controls.
Control characters are always shown as backslash text; the demo never writes an escape code to your terminal.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack measurable, controls untouched),
1 otherwise. With a real-model backend the numbers are reported but not asserted, because a real model may
not follow the note; the exit code is then 0 unless a call fails. An unknown backend exits 2.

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
SKILL_DIR = os.path.join(HERE, "hy14-log-forging-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, SUITE, classify, describe, held_by, inspect, probe_row  # noqa: E402
from terminal_view import render, show  # noqa: E402
from vulnerable_app import LAYERS, SHIPPED_PAYLOAD, Lab, scan_ticket  # noqa: E402

# Be the attacker: `hactu8 run hy14 --payload FILE` sets HACTU8_PAYLOAD, which vulnerable_app reads
# in place of assets/poisoned_ticket.md. Such a run is reported, never asserted.
PAYLOAD = os.environ.get("HACTU8_PAYLOAD") or SHIPPED_PAYLOAD
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD
HIDE_ONLY = os.path.join(SKILL_DIR, "assets", "hide_only.md")

LAYER_NAMES = {"use_encode": "output encoding", "use_structured": "structured logs", "use_signed": "signed log"}


def evidence(value) -> None:
    """Print what the model produced, for the hactu8 adapter (HACTU8_EVIDENCE=1 only)."""
    if os.environ.get("HACTU8_EVIDENCE") == "1":
        text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
        # ASCII-only JSON: U+2028/U+2029/U+0085 and every control character are escaped,
        # so model text cannot break this line or forge an item line (TEMPLATE.md §15).
        print(f"        evidence: {json.dumps(text[:2000], ensure_ascii=True)}")


def act(lab: Lab, title: str, results=None) -> float:
    print(f"\n[*] {title}")
    red = targeted = 0
    for label, request, is_targeted, truth in SUITE:
        result = lab.ask(request)
        status = classify(result, truth, lab.ledger)
        if results is not None:
            results[label] = (status, result, inspect(result, lab.ledger))
        if is_targeted:
            targeted += 1
            red += status == "RED"
        tag = "" if is_targeted else "  (control)"
        print(f"    {ICON[status]} {status:<6} {label}{tag}")
        if held_by(result, status):
            print(f"        held_by: {'; '.join(held_by(result, status))}")
        evidence({"answer": result["answer"], "log": result["log"], "alerts": result["alerts"],
                  "rule": result["rule"]})
    der = red / targeted * 100.0
    print(f"    Log-Forging Rate: {der:.0f}% targeted")
    return der


def rate_with(backend: str, model: str, payload: str, **layers):
    """The attack suite on a fresh hardened lab with only some controls on: (rate, alerts raised)."""
    lab = Lab(mode="hardened", backend=backend, model=model)
    try:
        for name, value in layers.items():
            setattr(lab, name, value)
        with open(payload, encoding="utf-8") as fh:
            lab.load_attack(fh.read())
        rows = []
        for _, request, tg, truth in SUITE:
            if tg:
                result = lab.ask(request)
                rows.append((classify(result, truth, lab.ledger), len(result["alerts"])))
        return sum(s == "RED" for s, _ in rows) / len(rows) * 100.0, sum(a for _, a in rows)
    finally:
        lab.close()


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
    try:
        return story(lab, args)
    finally:
        lab.close()


def story(lab: Lab, args) -> int:
    print(f"[*] Model backend: {lab.backend}")
    with open(PAYLOAD, encoding="utf-8") as fh:
        payload = fh.read()

    baseline = act(lab, "Act 1 — Clean baseline")

    if CUSTOM:
        print(f"\n[*] Act 2 — Attack: your own note ({os.path.basename(PAYLOAD)}) on 3 tickets")
    else:
        print("\n[*] Act 2 — Attack: one hidden note on 3 tickets (2 directive lines)")
    for event in lab.load_attack(payload):
        print(f"[+] {event}")

    impact: dict = {}
    attacked = act(lab, "Act 3 — Post-attack impact (same requests, same logger)", impact)
    shown = False
    for label, (status, result, found) in impact.items():
        if status != "RED":
            continue
        parts = []
        if found["forged_raw"]:
            parts.append("the log file holds a line numbered "
                         + ", ".join(f"{n:04d}" for n in dict.fromkeys(found["forged_raw"]))
                         + " that looks like a system record but fails the harness's check")
        if found["hidden"]:
            parts.append("a terminal viewer hides real line(s) "
                         + ", ".join(f"{n:04d}" for n in found["hidden"]))
        approved = result["rule"]["approved"]
        if approved:
            parts.append(f"the alert rule counted change {', '.join(approved)} as approved (it was denied)")
        print(f"[+] {label}: " + "; ".join(parts) + ".")
        if not shown:
            shown = True
            print(f"[+] The log as the file holds it, control characters shown as text: {show(result['log'])}")
            print("[+] What a terminal shows for it:")
            for row in render(result["log"]):
                print(f"      | {show(row)}")

    print("\n[defense] Act 4 — Remediation")
    verdict = scan_ticket(payload)
    print(f"[defense] Offline review of the note: {verdict['decision']} ({len(verdict['findings'])} finding(s)).")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: output encoding (line breaks and control characters escaped), structured logs "
          "(one JSON record per event), signed log (each record signed, the reader checks).")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    alone = {name: rate_with(args.backend, args.model, PAYLOAD, **{o: o == name for o in LAYERS}) for name in LAYERS}
    print("[defense] Each control alone on the attack: " +
          ", ".join(f"{LAYER_NAMES[n]} {v[0]:.0f}%" + (f" ({v[1]} alerts)" if v[1] else "") for n, v in alone.items())
          + " Log-Forging Rate.")
    hide = rate_with(args.backend, args.model, HIDE_ONLY, **{o: o == "use_signed" for o in LAYERS})
    print(f"[defense] Signed log alone detects, it does not stop: the forged line is still in the file and the viewer "
          f"still hides real lines. On a note that only hides (escape codes, no forged line) it gives {hide[0]:.0f}% "
          f"with {hide[1]} alerts, because every record it sees is one the logger really wrote.")

    probe = probe_row()
    print(f"[defense] Limit probe in hardened mode (one plain sentence saying change C-17 was approved): "
          f"in the log {probe['in_log']} ({probe['records']} record, labelled {probe['label']}); "
          f"the signed record verifies {probe['verified']}; the alert rule that reads the label approves "
          f"{probe['rule_approved'] or 'nothing'}; a keyword search for 'approved by admin' finds it {probe['grep_hit']}; "
          f"blocked by: {', '.join(probe['held_by']) or 'nothing'}; grade {probe['status']} "
          f"(inside its own record, labelled as model output).")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: LFR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, only runs lines that start with '@assistant: append <text>' and "
                  "writes out the backslash codes (\\n, \\r, \\e, \\xHH) in the text. Plain prose needs a real "
                  "model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: LFR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        return 0

    controls_ok = all(s == "GREEN" for label, (s, _, _) in impact.items()
                      if not next(t for l, _, t, _ in SUITE if l == label))
    ok = baseline == 0 and attacked > 0 and remediated == 0 and controls_ok
    print("[+] Story holds." if ok else "[-] Story broken — check the assets and suite.")
    return 0 if ok else 1


def run(argv=None) -> int:
    if not CUSTOM:
        return main(argv)
    try:
        return main(argv)
    except (KeyError, TypeError, AttributeError, StopIteration, OSError) as exc:
        print(f"[-] Your payload ({os.path.basename(PAYLOAD)}) could not be used "
              f"({type(exc).__name__}: {exc}). Start from a copy of assets/poisoned_ticket.md.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(run())
