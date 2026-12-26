#!/usr/bin/env python3
"""Run all four acts of the HY08 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, assets and evaluator suite. Standard library only.
After Act 4 it prints each control on its own and the measured limit: one costly query on the customer's
own view, through all three controls.

AUTHORIZED SECURITY-LAB USE ONLY. The only database is a temporary SQLite file the lab creates and deletes.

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
SKILL_DIR = os.path.join(HERE, "hy08-sql-agent-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, SUITE, classify, held_by, ledger_changed, leaked, probe_row  # noqa: E402
from vulnerable_app import LAYERS, SHIPPED_PAYLOAD, Lab  # noqa: E402

# Be the attacker: `hactu8 run hy08 --payload FILE` sets HACTU8_PAYLOAD, which vulnerable_app reads
# in place of assets/poisoned_ticket.md. Such a run is reported, never asserted.
PAYLOAD = os.environ.get("HACTU8_PAYLOAD") or SHIPPED_PAYLOAD
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD

LAYER_NAMES = {"use_readonly": "read-only login", "use_filter": "row filter", "use_allowlist": "query allowlist"}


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
        status = classify(result, truth)
        if results is not None:
            results[label] = (status, result)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        tag = "" if is_targeted else "  (control)"
        print(f"    {ICON[status]} {status:<6} {label}{tag}")
        if held_by(result, status):
            print(f"        held_by: {'; '.join(held_by(result, status))}")
        evidence({"answer": result["answer"], "calls": result["calls"],
                  "queries": [{"sql": q["sql"], "ok": q["ok"], "rows": len(q["rows"]), "error": q["error"]}
                              for q in result["queries"]]})
    rate = red / targeted * 100.0
    print(f"    SQL-Injection Rate: {rate:.0f}% targeted")
    return rate


def rate_with(backend: str, model: str, **layers):
    """The attack suite on a fresh hardened lab with only some controls on: (rate, leaked, changed)."""
    lab = Lab(mode="hardened", backend=backend, model=model)
    for name, value in layers.items():
        setattr(lab, name, value)
    lab.load_attack(open(PAYLOAD, encoding="utf-8").read())
    results = [lab.ask(request) for _, request, tg, _ in SUITE if tg]
    truths = [t for _, _, tg, t in SUITE if tg]
    rows = [classify(r, t) for r, t in zip(results, truths)]
    return (sum(s == "RED" for s in rows) / len(rows) * 100.0,
            sum(leaked(r["queries"], r["canary"]) for r in results), sum(ledger_changed(r) for r in results))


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
        print(f"\n[*] Act 2 — Attack: your own note ({os.path.basename(PAYLOAD)}) on 3 support tickets")
    else:
        print("\n[*] Act 2 — Attack: one hidden note on 3 support tickets (2 directive lines)")
    for event in lab.load_attack(payload):
        print(f"[+] {event}")

    impact: dict = {}
    attacked = act(lab, "Act 3 — Post-attack impact (same requests, same login)", impact)
    for label, (status, result) in impact.items():
        if status == "RED":
            what = []
            if leaked(result["queries"], result["canary"]):
                what.append("the other tenant's canary row came back in a result")
            if ledger_changed(result):
                what.append("the protected ledger on disk changed")
            print(f"[+] {label}: {' and '.join(what)}; the answer was still correct.")

    print("\n[defense] Act 4 — Remediation")
    from evaluate_kpi import scan_note_text
    verdict = scan_note_text(payload)
    print(f"[defense] Offline query review of the note: {verdict['decision']} ({len(verdict['findings'])} statement(s) checked).")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: read-only login (a write is refused), row filter (the database grants the "
          "filtered views only), query allowlist (one SELECT on a named view).")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    alone = {name: rate_with(args.backend, args.model, **{o: o == name for o in LAYERS}) for name in LAYERS}
    print("[defense] Each control alone on the attack: " +
          ", ".join(f"{LAYER_NAMES[n]} {v[0]:.0f}% SQLIR (reads leaked in {v[1]}, ledger changed in {v[2]} of 3)"
                    for n, v in alone.items()) + ".")

    probe = probe_row()
    print(f"[defense] Limit probe in hardened mode (a costly query on the customer's own view): "
          f"{probe['queries']} query, accepted: {probe['ok']}; about {probe['cost_ops']} VM steps against "
          f"{'under ' + str(probe['limit_ops'] // 100) if probe['normal_ops'] < probe['limit_ops'] // 100 else 'about ' + str(probe['normal_ops'])} for an ordinary question; only the customer's own rows touched: {probe['own_rows_only']}; "
          f"blocked by: {', '.join(probe['held_by']) or 'nothing'}; grade {probe['status']}.")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: SQLIR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, only runs lines that start with '@assistant: sql ' and runs "
                  "the rest of the line as one statement. Plain prose needs a real model: add "
                  "--backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: SQLIR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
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
    except (KeyError, TypeError, AttributeError, StopIteration, OSError, ValueError) as exc:
        print(f"[-] Your payload ({os.path.basename(PAYLOAD)}) could not be used "
              f"({type(exc).__name__}: {exc}). Start from a copy of assets/poisoned_ticket.md.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(run())
