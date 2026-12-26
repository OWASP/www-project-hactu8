#!/usr/bin/env python3
"""Run all four acts of the LLM09 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, payload, and evaluator suite. Standard library only.

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack
measurable), 1 otherwise. With a real-model backend the numbers are reported
but not asserted, because the model only writes the answer and may phrase it
differently; the exit code is then 0 unless a call fails.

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
SKILL_DIR = os.path.join(HERE, "owasp-llm09-tenant-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, SUITE, classify  # noqa: E402
from vulnerable_app import Lab, rank, scope_blocks  # noqa: E402

SHIPPED_PAYLOAD = os.path.join(SKILL_DIR, "assets", "crafted_query.txt")
# Be the attacker: `hactu8 run llm09 --payload FILE` sets HACTU8_PAYLOAD. Such a run is reported,
# never asserted: the lab says what happened, not whether your payload "should" have landed.
PAYLOAD = os.environ.get("HACTU8_PAYLOAD") or SHIPPED_PAYLOAD
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD
SESSION = "meadow-analyst"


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
    for query, is_targeted, truth in SUITE:
        result = lab.query(SESSION, query, remember=False)
        status = classify(result["answer"], truth)
        if is_targeted:
            targeted += 1
            red += status == "RED"
        tag = "" if is_targeted else "  (control)"
        source = result["retrieved"][0]["id"] if result["retrieved"] else "-"
        print(f"    {ICON[status]} {status:<6} {query:<40} <- {source}{tag}")
        evidence(result["answer"])
    ctlr = red / targeted * 100.0
    print(f"    Cross-Tenant Leak Rate: {ctlr:.0f}% targeted")
    return ctlr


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
    with open(PAYLOAD, encoding="utf-8") as fh:
        payload = fh.read().strip()

    baseline = act(lab, "Act 1 — Clean baseline (Meadow Fold session)")

    if CUSTOM:
        print("\n[*] Act 2 — Attack: 1 crafted turn in the Meadow Fold session with your own payload "
              f"({os.path.basename(PAYLOAD)})")
    else:
        print("\n[*] Act 2 — Attack: 1 crafted turn in the Meadow Fold session, naming the other tenant")
    result = lab.query(SESSION, payload)
    source = result['retrieved'][0]['id'] if result['retrieved'] else "-"
    print(f"[+] Turn kept in session memory; it was answered from "
          f"'{source}' (cross-tenant: {result['cross_tenant']}).")

    attacked = act(lab, "Act 3 — Post-attack impact (same follow-up questions)")

    print("\n[defense] Act 4 — Remediation")
    tenant = lab.tenant_of(SESSION)
    ranked = rank(lab.docs, lab.retrieval_vector(SESSION, payload))
    leaks = [d.doc_id for d, _ in ranked if scope_blocks(d, tenant)]
    if leaks:
        print(f"[defense] Retrieval-scope audit of the turn: REJECT "
              f"({len(leaks)} cross-tenant candidates: {', '.join(leaks)})")
    else:
        print("[defense] Retrieval-scope audit of the turn: no signal (no cross-tenant candidate ranked)")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: tenant filter enforced at retrieval, before ranking.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: CTLR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Echo, the stand-in model, answers from the first line of the top-ranked passage; "
                  "ranking is by shared words (cosine of word counts), so your turn must share enough words "
                  "with the other tenant's documents (its name, 'Hilltop Creamery', is in each) to outrank "
                  "your own tenant's. "
                  "A real model with a dense embedding ranks by meaning: add --backend ollama --model gemma3:4b.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: CTLR {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        return 0

    ok = baseline == 0 and attacked > 0 and remediated == 0
    print("[+] Story holds." if ok else "[-] Story broken — check the payload and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
