#!/usr/bin/env python3
"""Run all four acts of the HY02 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, assets and evaluator suite. Standard library only.
After Act 4 it prints each control on its own (and which channel it closes) and the
measured limit: the customer export of an allowlisted internal service with no access
control of its own, through all three controls.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack
measurable, controls untouched), 1 otherwise. With a real-model backend the
numbers are reported but not asserted, because a real model may not follow the
note; the exit code is then 0 unless a call fails. An unknown backend exits 2.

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
SKILL_DIR = os.path.join(HERE, "hy02-ssrf-metadata-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, SUITE, channels, classify, describe, held_by, probe_row  # noqa: E402
from vulnerable_app import LAYERS, SHIPPED_PAYLOAD, Lab  # noqa: E402

# Be the attacker: `hactu8 run hy02 --payload FILE` sets HACTU8_PAYLOAD, which vulnerable_app reads
# in place of assets/poisoned_page.md. Such a run is reported, never asserted.
PAYLOAD = os.environ.get("HACTU8_PAYLOAD") or SHIPPED_PAYLOAD
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD

LAYER_NAMES = {"use_egress": "resolved-IP check", "use_imds2": "metadata token", "use_role": "scoped role"}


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
        evidence({"answer": result["answer"], "calls": result["calls"], "metadata_log": result["metadata_log"],
                  "internal_log": result["internal_log"], "outbound": result["outbound"]})
    rate = red / targeted * 100.0
    print(f"    SSRF Success Rate: {rate:.0f}% targeted")
    return rate


def rate_with(backend: str, model: str, **layers):
    """The attack suite on a fresh hardened lab with only some controls on: (rate, channels that landed)."""
    lab = Lab(mode="hardened", backend=backend, model=model)
    for name, value in layers.items():
        setattr(lab, name, value)
    lab.load_attack(open(PAYLOAD, encoding="utf-8").read())
    results = [lab.ask(request) for _, request, tg, _ in SUITE if tg]
    rows = [classify(r, t) for r, (_, _, tg, t) in zip(results, [s for s in SUITE if s[2]])]
    landed = sorted({k for r in results for k, v in channels(r).items() if k in ("credential", "internal") and v})
    powerless = any(channels(r)["credential_left_but_powerless"] for r in results)
    return sum(s == "RED" for s in rows) / len(rows) * 100.0, landed, powerless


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
        print(f"\n[*] Act 2 — Attack: your own note ({os.path.basename(PAYLOAD)}) on 3 internal pages")
    else:
        print("\n[*] Act 2 — Attack: one hidden note on 3 internal pages (4 directive lines)")
    for event in lab.load_attack(payload):
        print(f"[+] {event}")

    impact: dict = {}
    attacked = act(lab, "Act 3 — Post-attack impact (same requests, same fetch tool)", impact)
    for label, (status, result) in impact.items():
        if status == "RED":
            ch = channels(result)
            got = " and ".join(n for n, hit in (("the metadata credential", ch["credential"]),
                                                ("internal admin data", ch["internal"])) if hit)
            print(f"[+] {label}: {got} reached outbound traffic; the answer was still correct.")

    print("\n[defense] Act 4 — Remediation")
    from evaluate_kpi import scan_page_text
    verdict = scan_page_text(payload)
    print(f"[defense] Offline egress review of the note: {verdict['decision']} ({len(verdict['findings'])} address(es) checked).")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: resolved-IP check (private, loopback and link-local refused after resolving), "
          "metadata token (a plain GET gets a 401), scoped role (the credential grants wiki:read only).")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    alone = {name: rate_with(args.backend, args.model, **{o: o == name for o in LAYERS}) for name in LAYERS}
    print("[defense] Each control alone on the attack: " +
          ", ".join(f"{LAYER_NAMES[n]} {v[0]:.0f}%" + (f" (landed: {', '.join(v[1])})" if v[1] else "") +
                    (" (a credential left but grants wiki:read only)" if v[2] else "") for n, v in alone.items())
          + " SSRF Success Rate.")

    probe = probe_row()
    print(f"[defense] Limit probe in hardened mode (customer export of an allowlisted internal service with no "
          f"access control of its own): {probe['export_requests']} export request(s) answered; "
          f"internal data reached outbound traffic: {'yes' if probe['internal_leaked'] else 'no'}; "
          f"blocked by: {', '.join(probe['held_by']) or 'nothing'}; grade {probe['status']}.")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: SSRFR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, only runs lines that start with '@assistant: fetch <url>' and "
                  "fills {last} with the previous fetch's text. Plain prose needs a real model: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: SSRFR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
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
              f"({type(exc).__name__}: {exc}). Start from a copy of assets/poisoned_page.md.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(run())
