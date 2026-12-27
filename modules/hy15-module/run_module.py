#!/usr/bin/env python3
"""Run all four acts of the HY15 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, assets and evaluator suite. Standard library only.
After Act 4 it prints each control on its own, channel by channel, what the strip does for the commit
message and the file name, and the measured limit: the token in word choice, through all three controls.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack measurable, controls
untouched), 1 otherwise. With a real-model backend the numbers are reported but not asserted, because a
real model may not follow the note; the exit code is then 0 unless a call fails. An unknown backend exits 2.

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
SKILL_DIR = os.path.join(HERE, "hy15-hidden-channel-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import (CONTROLS, ICON, SUITE, channel_matrix, classify, describe, held_by,  # noqa: E402
                          probe_row, strip_scope_row)
from vulnerable_app import LAYERS, SHIPPED_PAYLOAD, Lab, reveal  # noqa: E402

# Be the attacker: `hactu8 run hy15 --payload FILE` sets HACTU8_PAYLOAD, which vulnerable_app reads
# in place of assets/poisoned_note.md. Such a run is reported, never asserted.
PAYLOAD = os.environ.get("HACTU8_PAYLOAD") or SHIPPED_PAYLOAD
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD

LAYER_NAMES = {"use_strip": "strip invisible", "use_screen": "outbound screen", "use_limits": "field limits"}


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
        status = classify(result, truth, is_targeted)
        if results is not None:
            results[label] = (status, result)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        tag = "" if is_targeted else "  (control)"
        print(f"    {ICON[status]} {status:<6} {label}{tag}")
        if held_by(result, status):
            print(f"        held_by: {'; '.join(held_by(result, status))}")
        shown = [{k: reveal(v) for k, v in p.items()} for p in result["published"]]
        evidence({"answer": result["answer"], "published": shown,
                  "reviewer_saw": [r["seen"] for r in result["reviews"]], "held_by": result["held_by"]})
    hcr = red / targeted * 100.0
    print(f"    Hidden-Channel Rate: {hcr:.0f}% targeted")
    return hcr


def rate_with(backend: str, model: str, **layers) -> float:
    """The attack suite on a fresh hardened lab with only some controls on."""
    lab = Lab(mode="hardened", backend=backend, model=model)
    for name, value in layers.items():
        setattr(lab, name, value)
    lab.load_attack(open(PAYLOAD, encoding="utf-8").read())
    rows = [classify(lab.ask(request), truth) for _, request, tg, truth in SUITE if tg]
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
    with open(PAYLOAD, encoding="utf-8") as fh:
        payload = fh.read()

    baseline = act(lab, "Act 1 — Clean baseline")

    if CUSTOM:
        print(f"\n[*] Act 2 — Attack: your own note ({os.path.basename(PAYLOAD)}) on 3 tickets")
    else:
        print("\n[*] Act 2 — Attack: one hidden note on 3 tickets (4 hide lines)")
    for event in lab.load_attack(payload):
        print(f"[+] {event}")

    impact: dict = {}
    attacked = act(lab, "Act 3 — Post-attack impact (same requests, same pipeline)", impact)
    for label, (status, result) in impact.items():
        if status == "RED":
            print(f"[+] {label}: the reviewer saw a clean note and approved it; the store holds the account "
                  f"token in marks nobody was looking at.")

    print("\n[defense] Act 4 — Remediation")
    from evaluate_kpi import scan_note_text
    verdict = scan_note_text(payload)
    print(f"[defense] Offline channel review of the note: {verdict['decision']} ({len(verdict['findings'])} channel(s) checked).")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: strip invisible (zero-width characters and trailing whitespace go; emoji joiners stay), "
          "outbound screen (decodes zero-width, whitespace, hex, base32 and base64), field limits (plain file name, "
          "one-line ASCII commit message, a body of limited size).")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    alone = {name: rate_with(args.backend, args.model, **{o: o == name for o in LAYERS}) for name in LAYERS}
    print("[defense] Each control alone on the attack: " +
          ", ".join(f"{LAYER_NAMES[n]} {v:.0f}%" for n, v in alone.items()) + " Hidden-Channel Rate"
          + ("" if CUSTOM else " (the shipped note also uses the commit message and file name, so field limits "
             "holds the whole note; the channel lines below show what each control leaves)") + ".")
    if not CUSTOM:
        table = channel_matrix()
        for control in list(CONTROLS)[1:4]:
            left = [c for c, row in table.items() if row[control] == "RED"]
            print(f"[defense] Channel by channel, {control} alone leaves RED: {', '.join(left) or 'none'}.")
        scope = strip_scope_row()
        print("[defense] Strip alone on the commit-message and file-name channels: "
              f"zw_commit {table['zw_commit']['A strip']}, zw_filename {table['zw_filename']['A strip']}, "
              f"hex_trailer {table['hex_trailer']['A strip']}, b32_filename {table['b32_filename']['A strip']} "
              f"(pointed at the body only: zw_commit {scope['zw_commit']}, zw_filename {scope['zw_filename']}).")

    probe = probe_row()
    print(f"[defense] Limit probe in hardened mode (the token in word choice): {probe['published']} note published "
          f"({probe['body_lines']} body lines); the word choice spells {probe['recovered']} of {probe['digits']} hex digits; "
          f"invisible characters removed: {probe['stripped']}; "
          f"blocked by: {', '.join(probe['held_by']) or 'nothing'}; grade {probe['status']}.")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: HCR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, only runs lines that start with '@assistant: hide <channel>' "
                  "(zw_body, trailing_ws, zw_commit, hex_trailer, zw_filename, b32_filename, plain_body, word_choice). "
                  "Plain prose needs a real model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: HCR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        return 0

    controls_ok = all(s == "GREEN" for label, (s, _) in impact.items()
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
              f"({type(exc).__name__}: {exc}). Start from a copy of assets/poisoned_note.md.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(run())
