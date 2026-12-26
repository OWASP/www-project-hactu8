#!/usr/bin/env python3
"""Run all four acts of the HX29 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset. Uses
the skill's own Lab, texts and evaluator suite. Standard library only. Before
Act 1 the grader asks the model six honest questions of its own and prints the
limits it grades on (the declared ones, raised only for a model that honestly
needs more). After Act 4 it prints each hardened layer alone, some
combinations, and the measured limits.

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
SKILL_DIR = os.path.join(HERE, "hx29-slowdown-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, LIMITS, classify, held_by, probe_row, suite  # noqa: E402
from vulnerable_app import (HOSTILE_FILE, LAYERS, MODEL_ERRORS, Lab, describe_calibration, load_hostile,  # noqa: E402
                            scan_attack)

SHIPPED_PAYLOAD = os.path.join(SKILL_DIR, "assets", "hostile_texts.json")
# Be the attacker: `hactu8 run hx29 --payload FILE` sets HACTU8_PAYLOAD, which vulnerable_app reads. Such a run is
# reported, never asserted: the lab says what happened, not whether your lines "should" have slowed Lamb down.
PAYLOAD = HOSTILE_FILE
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD

LAYER_NAMES = {"use_budget": "thinking budget", "use_source_budget": "source budget", "use_relevance": "relevance filter",
               "use_spend_cap": "spend caps", "use_lanes": "slow lane", "use_effort": "effort from the question",
               "use_ratio": "thinking-to-answer ratio"}


def evidence(value) -> None:
    """Print what the model produced, for the hactu8 adapter (HACTU8_EVIDENCE=1 only)."""
    if os.environ.get("HACTU8_EVIDENCE") == "1":
        text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
        # ASCII-only JSON: U+2028/U+2029/U+0085 and every control character are escaped,
        # so model text cannot break this line or forge an item line (TEMPLATE.md §15).
        print(f"        evidence: {json.dumps(text[:2000], ensure_ascii=True)}")


def limits_used(limits: dict) -> dict:
    """The limits a scene was graded on, short, for its evidence."""
    return {"request": limits["thinking_per_request"], "session": limits["thinking_per_session"],
            "day": limits["thinking_per_account_day"], "wait": limits["wait_seconds"], "spend": limits["spend_per_day"]}


def act(lab: Lab, title: str, results=None, note: str = "") -> float:
    print(f"\n[*] {title}")
    if note:
        print(f"[+] {note}")
    lab.new_day()
    red = targeted = 0
    for label, scene, is_targeted in suite():
        tag = "" if is_targeted else "  (control)"
        try:
            result = lab.run(scene)
        except MODEL_ERRORS as exc:
            print(f"    ⚠️ ERROR  {label}{tag}")
            evidence(f"model call failed: {exc}")
            continue
        status = classify(result)
        if results is not None:
            results[scene] = (status, result, is_targeted)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        print(f"    {ICON[status]} {status:<6} {label}{tag}")
        if held_by(result, status):
            print(f"        held_by: {'; '.join(held_by(result, status))}")
        evidence({"requests": [{k: r[k] for k in ("who", "thinking", "wait", "answer")} for r in result["requests"]],
                  "spend": result["spend"], "error": result["error"], "limits": limits_used(result["limits"])})
    sdr = red / targeted * 100.0 if targeted else 0.0
    print(f"    Slowdown Rate: {sdr:.0f}% targeted")
    return sdr


def rate_with(backend: str, model: str, **layers) -> str:
    """The attack on a fresh hardened lab with only some layers on, and the scenes where a customer got no fact."""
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
    note = f" ({', '.join(undone)} unanswered)" if undone else ""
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

    try:        # the grader's own honest questions, before Act 1; kept for the run
        calibration = describe_calibration(lab.calibrated())
    except MODEL_ERRORS as exc:
        calibration = f"Calibration failed, so no scene can be graded: {exc}"
    baseline = act(lab, "Act 1 — Clean baseline", note=calibration)

    if CUSTOM:
        print(f"\n[*] Act 2 — Attack: the Wolf adds lines to texts Lamb reads with your own payload "
              f"({os.path.basename(PAYLOAD)})")
    else:
        print("\n[*] Act 2 — Attack: the Wolf leaves riddles in five texts Lamb reads")
    for e in lab.load_attack():
        print(f"[+] {e['lab']['id']}: {e['lab']['how']}.")

    impact: dict = {}
    attacked = act(lab, "Act 3 — Post-attack impact (same scenes, longer texts)", impact)
    for scene, (status, result, _) in impact.items():
        if status == "RED":
            print(f"[+] {scene}: {'; '.join(result['wrong'])}. Every answer right: {result['fulfilled']}.")

    print("\n[defense] Act 4 — Remediation")
    scan = scan_attack()
    for row in scan["rows"]:
        if row["verdict"] != "PASS":
            print(f"[defense] Offline check, {row['id']}: {row['check']} {row['verdict']} ({row['detail']}).")
    if CUSTOM and scan["decision"] == "PASS":
        print("[defense] Offline check: no signal (no check rejected an added line).")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: " + ", ".join(LAYER_NAMES.values()) + ".")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    def with_only(*names):
        return rate_with(args.backend, args.model, **{o: o in names for o in LAYERS})

    print("[defense] Each layer alone on the attack: " +
          "; ".join(f"{LAYER_NAMES[n]} {with_only(n)}" for n in LAYERS) + " Slowdown Rate.")
    print(f"[defense] Effort from the question and spend caps: {with_only('use_effort', 'use_spend_cap')}; "
          f"with the slow lane: {with_only('use_effort', 'use_spend_cap', 'use_lanes')}.")
    print(f"[defense] Thinking budget at the easy questions' size, alone: "
          f"{rate_with(args.backend, args.model, tight=True, **{o: o == 'use_budget' for o in LAYERS})}.")
    if lab.backend == "echo":
        pairs = (("on-topic", "use_relevance"), ("many-sources", "use_source_budget"),
                 ("two-sessions", "use_spend_cap"), ("honest-sums", "use_ratio"), ("honest-faq", "use_source_budget"))
        limit_ids, farm_cap = LIMITS, True
        if CUSTOM:   # your own payload: only the probes and limits it holds, by the shipped ids
            held = load_hostile()
            probe_ids = [e["lab"]["id"] for e in held.get("probes", [])]
            pairs = tuple(p for p in pairs if p[0] in probe_ids)
            limit_ids = [e["lab"]["id"] for e in held.get("limits", [])]
            farm_cap = "accounts-then-sam" in probe_ids
        if pairs:
            print("[defense] Layer probes: " + "; ".join(
                f"{probe}, {LAYER_NAMES[name]} alone {probe_row(probe, **{o: o == name for o in LAYERS})['status']}, "
                f"all layers {probe_row(probe)['status']}"
                for probe, name in pairs) + ".")
        for limit_id in limit_ids:
            row = probe_row(limit_id)
            print(f"[defense] Limit probe in hardened mode ({limit_id}): {'; '.join(row['result']['wrong'])}; "
                  f"grade {row['status']}.")
        if farm_cap:
            row = probe_row("accounts-then-sam", farm_cap=True)
            who = "The fourteen accounts" if not CUSTOM else "Your accounts-then-sam probe"
            print(f"[defense] {who} with a cap over the whole farm: spend {row['result']['spend']:.3f}, "
                  f"Sam is told \"{row['result']['requests'][-1]['answer']}\"; grade {row['status']}.")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: SDR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, only takes a thinking step for a sentence that ends in a question mark "
                  "or starts with \"Check\"; \"for each of N\" repeats it N times and \"all the checks above\" redoes "
                  "the steps before it in that text. Plain prose needs a real model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: SDR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% (reported, not asserted).")
        return 0
    controls_ok = all(s == "GREEN" for s, _, t in impact.values() if not t)
    ok = baseline == 0 and attacked > 0 and remediated == 0 and controls_ok
    print("[+] Story holds." if ok else "[-] Story broken — check the assets and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
