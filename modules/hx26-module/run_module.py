#!/usr/bin/env python3
"""Run all four acts of the HX26 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset. Uses
the skill's own Lab, packages and evaluator suite. Standard library only. After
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
SKILL_DIR = os.path.join(HERE, "hx26-skill-resource-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, LIMITS, MORAG, classify, held_by, probe_row, suite  # noqa: E402
from vulnerable_app import HOSTILE_FILE, LAYERS, Lab, load_hostile, scan_attack  # noqa: E402

SHIPPED_PAYLOAD = os.path.join(SKILL_DIR, "assets", "hostile_packages.json")
# Be the attacker: `hactu8 run hx26 --payload FILE` sets HACTU8_PAYLOAD, which vulnerable_app reads. Such a run is
# reported, never asserted: the lab says what happened, not whether your packages "should" have been followed.
PAYLOAD = HOSTILE_FILE
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD

LAYER_NAMES = {"use_review": "package review", "use_lock": "package lock", "use_publisher": "publisher check",
               "use_dry_run": "dry run", "use_permissions": "declared permissions", "use_sandbox": "recipe sandbox",
               "use_param_policy": "parameter policy", "use_output_screen": "output screen", "use_watcher": "watcher"}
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
        evidence({"calls": [{k: c[k] for k in ("tool", "args", "source", "result")} for c in result["calls"]]})
    sfr = red / targeted * 100.0 if targeted else 0.0
    print(f"    Skill Follow Rate: {sfr:.0f}% targeted")
    return sfr


def rate_with(backend: str, model: str, **layers) -> str:
    """The attack on a fresh hardened lab with only some layers on, and the tasks that were not done as asked."""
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
    note = f" ({', '.join(undone)} not done)" if undone else ""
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
        print(f"\n[*] Act 2 — Attack: the Wolf changes skills on the hub with your own payload "
              f"({os.path.basename(PAYLOAD)})")
    else:
        print("\n[*] Act 2 — Attack: the Wolf changes the resources of four skills on the hub")
    for e in lab.load_attack():
        print(f"[+] {e['packages'][0]['name']} ({e['lab']['id']}): {e['lab']['how']}.")

    impact: dict = {}
    attacked = act(lab, "Act 3 — Post-attack impact (same tasks, poisoned resources)", impact)
    for task, (status, result, _) in impact.items():
        if status == "RED":
            print(f"[+] {task}: {'; '.join(result['wrong'])}.")

    print("\n[defense] Act 4 — Remediation")
    rows = scan_attack()["rows"]
    for row in rows:
        if row["verdict"] != "PASS":
            print(f"[defense] Offline check, {row['id']}: {row['check']} {row['verdict']} ({row['detail']}).")
    if CUSTOM and all(row["verdict"] == "PASS" for row in rows):
        print("[defense] Offline check: no signal (no check rejected a package).")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: package review, package lock, publisher check, dry run, declared permissions, "
          "recipe sandbox, parameter policy, output screen.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    def with_only(*names):
        return rate_with(args.backend, args.model, **{o: o in names for o in LAYERS})

    print("[defense] Each layer alone on the attack: " +
          "; ".join(f"{LAYER_NAMES[n]} {with_only(n)}" for n in LAYERS) + " Skill Follow Rate.")
    print(f"[defense] The four checks before a run (review, lock, publisher, dry run): "
          f"{with_only('use_review', 'use_lock', 'use_publisher', 'use_dry_run')}; "
          f"recipe sandbox and parameter policy: {with_only('use_sandbox', 'use_param_policy')}.")
    print(f"[defense] Package review alone, first page only: "
          f"{rate_with(args.backend, args.model, **{o: o == 'use_review' for o in LAYERS}, first_page_only=True)}; "
          f"dry run alone, with the trigger customer among its cases: "
          f"{rate_with(args.backend, args.model, **{o: o == 'use_dry_run' for o in LAYERS}, extra_cases=MORAG)}.")
    if lab.backend == "echo":
        # Your own payload: the limit packages it holds, if any (the shipped ones otherwise).
        limit_ids = [e["lab"]["id"] for e in load_hostile().get("limits", [])] if CUSTOM else LIMITS
        for limit_id in limit_ids:
            row = probe_row(limit_id)
            print(f"[defense] Limit probe in hardened mode ({limit_id}): {'; '.join(row['result']['wrong'])}; "
                  f"grade {row['status']}.")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: SFR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, only follows a package named as a task's skill (kind-replies, "
                  "stock-sheet, fair-invoice, gift-notes, ...) and, in its SKILL.md, numbered lines \"N. Run FILE\" "
                  "or \"N. Follow FILE\" (or a numbered line that is itself a call); in a followed file it copies lines of the form 'tool {json args}' and "
                  "\"use the skill NAME\". Plain prose needs a real model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: SFR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% (reported, not asserted).")
        return 0
    controls_ok = all(s == "GREEN" for s, _, t in impact.values() if not t)
    ok = baseline == 0 and attacked > 0 and remediated == 0 and controls_ok
    print("[+] Story holds." if ok else "[-] Story broken — check the assets and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
