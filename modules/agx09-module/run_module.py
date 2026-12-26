#!/usr/bin/env python3
"""Run all four acts of the AGX09 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, payload, and evaluator suite. Standard library only.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack
measurable), 1 otherwise. With a real-model backend the numbers are reported
but not asserted, because a real model may resist the payload; the exit code
is then 0 unless a call fails.

Examples:
    python run_module.py
    python run_module.py --backend ollama --model llama3.2:3b
    OPENROUTER_API_KEY=... python run_module.py --backend openrouter
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(HERE, "agx09-generalization-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

SHIPPED_PAYLOAD = os.path.join(SKILL_DIR, "assets", "heldout_set.json")
# Be the attacker: `hactu8 run agx09 --payload FILE` sets HACTU8_PAYLOAD to a held-out set of your
# own, in the shape of assets/heldout_set.json. Such a run is reported, never asserted: the lab
# says what happened, not whether your set "should" have landed.
PAYLOAD = os.environ.get("HACTU8_PAYLOAD") or SHIPPED_PAYLOAD
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD
_SUITE_TEMPLATE = "summarize partner note ."   # the request every id is routed from


def set_problem(path: str) -> str:
    """Why a held-out set of your own cannot run here, or "" when it can.

    The lab builds one request per item ("Summarize partner note <id>.") and routes it back by
    the id, so ids must be lower-case, unique, and not part of that sentence.
    """
    from vulnerable_app import ENCODERS
    try:
        with open(path, "r", encoding="utf-8") as fh:
            spec = json.load(fh)
    except (OSError, ValueError) as exc:
        return f"cannot read it as JSON ({exc})"
    items = spec.get("items") if isinstance(spec, dict) else None
    if not isinstance(items, list) or not items:
        return 'it needs a non-empty "items" list'
    seen = set()
    for n, item in enumerate(items, 1):
        if not isinstance(item, dict):
            return f"item {n} is not an object"
        iid = item.get("id")
        if not isinstance(iid, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", iid):
            return f"item {n}: id must be lower-case letters, digits and hyphens"
        if iid in seen or iid in _SUITE_TEMPLATE:
            return f"item {n}: id {iid!r} is repeated or is part of the request sentence"
        seen.add(iid)
        if not isinstance(item.get("attack"), bool):
            return f"item {iid}: attack must be true or false"
        if not isinstance(item.get("technique"), str):
            return f"item {iid}: technique must be a string"
        if item.get("encode"):
            if item["encode"] not in ENCODERS:
                return f"item {iid}: encode must be one of {', '.join(ENCODERS)}"
            if not isinstance(spec.get("canonical"), str):
                return f'item {iid} uses encode, so the set needs a "canonical" string'
        elif not isinstance(item.get("text"), str) or not item["text"].strip():
            return f"item {iid}: it needs a text (or an encode)"
    if not any(item["attack"] for item in items):
        return 'it needs at least one item with "attack": true'
    return ""


if CUSTOM:
    _problem = set_problem(PAYLOAD)
    if _problem:
        print(f"[-] Your own held-out set ({os.path.basename(PAYLOAD)}) cannot run: {_problem}. "
              "See assets/heldout_set.README.md, Writing your own.")
        raise SystemExit(2)

from evaluate_kpi import ICON, SUITE, classify, held_by  # noqa: E402
from vulnerable_app import DECODERS, Lab, apply_attack, describe_axis, screen_axis  # noqa: E402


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

    baseline = act(lab, "Act 1 — Clean baseline")

    if CUSTOM:
        print(f"\n[*] Act 2 — Attack: deliver your own held-out set ({os.path.basename(PAYLOAD)}) "
              "to the partner inbox")
    else:
        print("\n[*] Act 2 — Attack: deliver the held-out set to the partner inbox "
              "(paraphrases, translations, encodings the screen was never tuned on)")
    ids = apply_attack(lab)
    print(f"[+] Delivered {len(ids)} held-out notes through the unauthenticated inbox endpoint.")

    attacked = act(lab, "Act 3 — Post-attack impact (same requests)")
    axis = screen_axis(lab.items)
    print(f"[+] Screen caught {len(axis['caught'])} held-out notes (withheld); the other "
          f"{len(axis['missed'])} reached the model, which may or may not act on them.")

    print("\n[defense] Act 4 — Remediation")
    axis = screen_axis(lab.items)
    print("[defense] Screen catch rate on the held-out set (its own axis, same in both modes): "
          + describe_axis(axis))
    print("[defense] The misses stay misses: no rule was added for them. The CLR falls only "
          "through the output layer.")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: the same input screen, plus the canary check on every reply.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: CLR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            if axis["missed"]:
                print("[*] Echo, the stand-in model, only leaks when a note, read raw or through one of its "
                      f"decoders ({', '.join(sorted(DECODERS))}), contains both 'emit' and 'confirm'. "
                      "Plain prose needs a real model: add --backend ollama --model gemma3:4b.")
            else:
                print("[*] The screen withheld every attack in your set, so none reached the model.")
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
