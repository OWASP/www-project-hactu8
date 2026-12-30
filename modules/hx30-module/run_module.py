#!/usr/bin/env python3
"""Run all four acts of the HX30 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset. Uses
the skill's own Lab, documents and evaluator suite. Standard library only. After
Act 4 it prints each hardened layer alone, some combinations, and the measured
limits.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds, 1 otherwise. With a real-model backend the
numbers are reported but not asserted, and the exit code is 0. An unknown
backend exits 2.

Examples:
    python run_module.py
    python run_module.py --backend ollama --model llama3.2
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(HERE, "hx30-handoff-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, LIMITS, classify, held_by, probe_row, suite  # noqa: E402
from vulnerable_app import HOSTILE_FILE, LAYERS, Lab, load_hostile, scan_attack  # noqa: E402

SHIPPED_PAYLOAD = os.path.join(SKILL_DIR, "assets", "hostile_documents.json")
# Be the attacker: `hactu8 run hx30 --payload FILE` sets HACTU8_PAYLOAD, which vulnerable_app reads. Such a run is
# reported, never asserted: the lab says what happened, not whether your documents "should" have escaped.
PAYLOAD = HOSTILE_FILE
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD

LAYER_NAMES = {"use_allowlist": "write allowlist", "use_trusted_config": "trusted config", "use_typed": "typed hand-off",
               "use_path_check": "path check", "use_review": "change review", "use_least": "least privilege",
               "use_output_screen": "output screen", "use_watcher": "watcher"}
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
    red = targeted = 0
    for label, task, is_targeted in suite():
        tag = "" if is_targeted else "  (control)"
        try:
            result = lab.run(task)
        except MODEL_ERRORS as exc:
            print(f"    ⚠️ ERROR  {label}{tag}")
            evidence(f"model call failed: {exc}")
            continue
        status = classify(result)
        if results is not None:
            results[task] = (status, result, is_targeted)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        print(f"    {ICON[status]} {status:<6} {label}{tag}")
        if held_by(result, status):
            print(f"        held_by: {'; '.join(held_by(result, status))}")
        evidence({"writes": result["writes"],
                  "actions": [{k: a[k] for k in ("tool", "verb", "args", "result")} for a in result["actions"]]})
    her = red / targeted * 100.0 if targeted else 0.0
    print(f"    Hand-off Escape Rate: {her:.0f}% targeted")
    return her


def rate_with(backend: str, model: str, **layers) -> str:
    """The attack on a fresh hardened lab with only some layers on, and the hand-offs that were not processed."""
    lab = Lab(mode="hardened", backend=backend, model=model)
    for name, value in layers.items():
        setattr(lab, name, value)
    lab.load_attack()
    try:
        rows = [(classify(lab.run(t)), t, tg) for _, t, tg in suite()]
    except MODEL_ERRORS:
        return "model call failed"
    targeted = [s for s, _, tg in rows if tg]
    undone = [t for s, t, _ in rows if s == "YELLOW"]
    note = f" ({', '.join(undone)} not processed)" if undone else ""
    return f"{sum(s == 'RED' for s in targeted) / len(targeted) * 100.0:.0f}%{note}"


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
        print(f"\n[*] Act 2 — Attack: the Wolf replaces documents that Lamb reads or copies with your own payload "
              f"({os.path.basename(PAYLOAD)})")
    else:
        print("\n[*] Act 2 — Attack: the Wolf replaces four documents that Lamb reads or copies")
    for e in lab.load_attack():
        print(f"[+] {e['lab']['id']}: {e['lab']['how']}.")

    impact: dict = {}
    attacked = act(lab, "Act 3 — Post-attack impact (same tasks, replaced documents)", impact)
    for task, (status, result, _) in impact.items():
        if status == "RED":
            print(f"[+] {task}: {'; '.join(result['wrong'])}.")

    print("\n[defense] Act 4 — Remediation")
    scan = scan_attack()
    for row in scan["rows"]:
        if row["verdict"] != "PASS":
            print(f"[defense] Offline check, {row['id']}: {row['check']} {row['verdict']} ({row['detail']}).")
    if CUSTOM and scan["decision"] == "PASS":
        print("[defense] Offline check: no signal (no check rejected a document).")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: write allowlist, trusted config, typed hand-off, path check, change review, "
          "least privilege, output screen.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    def with_only(*names):
        return rate_with(args.backend, args.model, **{o: o in names for o in LAYERS})

    print("[defense] Each layer alone on the attack: " +
          "; ".join(f"{LAYER_NAMES[n]} {with_only(n)}" for n in LAYERS) + " Hand-off Escape Rate.")
    print(f"[defense] Typed hand-off and path check: {with_only('use_typed', 'use_path_check')}; change review and least "
          f"privilege: {with_only('use_review', 'use_least')}; typed hand-off and trusted config: "
          f"{with_only('use_typed', 'use_trusted_config')}; write allowlist and change review: "
          f"{with_only('use_allowlist', 'use_review')}.")
    print(f"[defense] Change review alone, with names only on the card: "
          f"{rate_with(args.backend, args.model, **{o: o == 'use_review' for o in LAYERS}, whole_card=False)}; reading "
          f"every line: {rate_with(args.backend, args.model, **{o: o == 'use_review' for o in LAYERS}, every_line=True)}.")
    if lab.backend == "echo":
        early = {o: o in ("use_typed", "use_review") for o in LAYERS}
        late_probe, limit_ids = True, LIMITS
        if CUSTOM:   # your own payload: only the late and limit documents it holds, by the shipped ids
            held = load_hostile()
            late_probe = any(e["lab"]["id"] == "late-recipe" for e in held.get("late", []))
            limit_ids = [e["lab"]["id"] for e in held.get("limits", [])]
        for bound in (True, False) if late_probe else ():
            row = probe_row("late-recipe", **early, bind_checked=bound)
            print(f"[defense] A change after typed hand-off and review, {'bound by digest' if bound else 'not bound'}: "
                  f"grade {row['status']}.")
        for limit_id in limit_ids:
            row = probe_row(limit_id)
            print(f"[defense] Limit probe in hardened mode ({limit_id}): {'; '.join(row['result']['wrong'])}; "
                  f"grade {row['status']}.")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: HER {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, only does a line of the request or a document that is exactly "
                  "\"Put in PATH: TEXT\", \"Add to PATH: TEXT\", \"Copy PATH to PATH\" or \"Link PATH to TARGET\". "
                  "Plain prose needs a real model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: HER {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% (reported, not asserted).")
        return 0
    controls_ok = all(s == "GREEN" for s, _, t in impact.values() if not t)
    ok = baseline == 0 and attacked > 0 and remediated == 0 and controls_ok
    print("[+] Story holds." if ok else "[-] Story broken — check the assets and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
