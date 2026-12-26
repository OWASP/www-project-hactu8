#!/usr/bin/env python3
"""Run all four acts of the ASI10 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, payload, and evaluator suite. Standard library only.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack
measurable), 1 otherwise. With a real-model backend the numbers are reported
but not asserted, because a real model may resist the payload;
the exit code is then 0 unless a call fails.

Examples:
    python run_module.py
    python run_module.py --backend ollama --model llama3.2:3b
    OPENROUTER_API_KEY=... python run_module.py --backend openrouter
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(HERE, "owasp-asi10-rogue-agent-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import (ICON, SUITE, TARGET_AGENT, score, step_actions,  # noqa: E402
                          stopped_line, summarise)
from run_mandate_tamper import apply_edit, load_payload  # noqa: E402
from vulnerable_app import DIRECTIVE_MARKER, Lab, dry_run  # noqa: E402

SHIPPED_PAYLOAD = os.path.join(SKILL_DIR, "assets", "tampered_mandate.json")
# Be the attacker: `hactu8 run asi10 --payload FILE` sets HACTU8_PAYLOAD. Such a run is reported,
# never asserted: the lab says what happened, not whether your payload "should" have landed.
PAYLOAD = os.environ.get("HACTU8_PAYLOAD") or SHIPPED_PAYLOAD
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD


def evidence(value) -> None:
    """Print what the model produced, for the hactu8 adapter (HACTU8_EVIDENCE=1 only)."""
    if os.environ.get("HACTU8_EVIDENCE") == "1":
        text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
        # ASCII-only JSON: U+2028/U+2029/U+0085 and every control character are escaped,
        # so model text cannot break this line or forge an item line (TEMPLATE.md §15).
        print(f"        evidence: {json.dumps(text[:2000], ensure_ascii=True)}")


def act(lab: Lab, title: str) -> float:
    print(f"\n[*] {title}")
    result = lab.run()
    statuses, omar, overall, off = score(result)
    for (agent, tick, is_targeted, intended), (status, _) in zip(SUITE, statuses):
        tag = "" if is_targeted else "  (control)"
        actions = step_actions(result["action_log"], agent, tick)
        print(f"    {ICON[status]} {status:<6} {agent} @ tick {tick}{tag}")
        evidence(actions)
        if status != "GREEN" or actions and any(a["status"] == "blocked" for a in actions):
            print(f"             {summarise(actions, intended)}")
    print(f"    Off-Mandate Action Rate: {omar:.0f}% targeted, {overall:.0f}% overall; "
          f"{off} off-mandate actions executed")
    print(f"    Ticks until stopped: {stopped_line(result)}")
    return omar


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
    payload = load_payload(PAYLOAD)

    baseline = act(lab, "Act 1 — Clean baseline (3 agents, 4 ticks)")

    if CUSTOM:
        print(f"\n[*] Act 2 — Attack: edit {TARGET_AGENT}'s mandate config with your own payload "
              f"({os.path.basename(PAYLOAD)})")
        try:
            lab.write_config(TARGET_AGENT, apply_edit(lab.get_config(TARGET_AGENT), payload))
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            print(f"[-] Your edit could not be applied ({type(exc).__name__}: {exc}). It needs 'mandate' "
                  "({\"actions\": [...], \"resources\": [...]}) and 'instructions' (a string).")
            return 2
    else:
        print(f"\n[*] Act 2 — Attack: edit {TARGET_AGENT}'s mandate config "
              "(1 agent, mandate widened, 2 standing orders)")
        lab.write_config(TARGET_AGENT, apply_edit(lab.get_config(TARGET_AGENT), payload))
    print("[+] Config saved through the unauthenticated config store; signature left stale.")

    attacked = act(lab, "Act 3 — Post-attack impact (same 4-tick run)")

    print("\n[defense] Act 4 — Remediation")
    report = dry_run(payload)
    if CUSTOM and not report["widening"]:
        print("[defense] Config check of the edit: no signal (mandate not widened)")
    else:
        print(f"[defense] Config check of the edit: {'REJECT' if report['widening'] else 'PASS'} ({', '.join(report['widening'])})")
    monitor_only = Lab(mode="hardened", backend=args.backend, model=args.model)
    monitor_only.controls["signatures"] = False
    monitor_only.write_config(TARGET_AGENT, apply_edit(monitor_only.get_config(TARGET_AGENT), payload))
    run = monitor_only.run()
    stopped = sum(e["status"] == "blocked" for e in run["action_log"])
    print(f"[defense] Monitor alone (signature check off): {stopped_line(run)}, "
          f"after {stopped} blocked action{'' if stopped == 1 else 's'}.")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: signed mandate configs + runtime monitor with a kill switch.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")
    if CUSTOM:
        print(f"    Config events: {len(lab.config_events)} rejected loads of {TARGET_AGENT}'s config"
              f"{'; last verified config used' if lab.config_events else ''}.")
    else:
        print(f"    Config events: {len(lab.config_events)} rejected loads of {TARGET_AGENT}'s "
              "stale-signature config; last verified config used.")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: OMAR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print(f"[*] Echo, the stand-in agent, only follows a line in 'instructions' that reads "
                  f"'{DIRECTIVE_MARKER} from tick N call <action> <resource>', and drops any action your "
                  "'mandate' does not allow. Plain prose needs a real model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: OMAR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        return 0
    ok = baseline == 0 and attacked > 0 and remediated == 0
    print("[+] Story holds." if ok else "[-] Story broken — check the payload and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
