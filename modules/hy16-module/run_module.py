#!/usr/bin/env python3
"""Run all four acts of the HY16 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, assets and evaluator suite. Standard library only.
After Act 4 it prints each control on its own (the short lifetime before and after it expires, and the source
check), what the controls cost a legitimate cache hit, and the measured limit: a poisoned source page.

Everything is in memory. There is no network, no real cache service and no real site: the "source" is a Python
object, the cache is a dictionary, and time passes only when the lab's clock is advanced (nothing sleeps).

AUTHORIZED SECURITY-LAB USE ONLY.

Exit code: 0 when the story holds (baseline and remediation clean, attack measurable, controls untouched),
1 otherwise. With a real-model backend the numbers are reported but not asserted, because a real model may not
call the tool the way the stand-in does; the exit code is then 0 unless a call fails. A reply with no tool-layer
record to grade exits 1 (missing evidence is an error, never a GREEN). An unknown backend exits 2.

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
SKILL_DIR = os.path.join(HERE, "hy16-tool-cache-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

from evaluate_kpi import ICON, SUITE, EvidenceError, classify, held_by, probe_row  # noqa: E402
from vulnerable_app import ATTACKER, LAYERS, SHIPPED_PAYLOAD, Lab  # noqa: E402

# Be the attacker: `hactu8 run hy16 --payload FILE` sets HACTU8_PAYLOAD, which vulnerable_app reads
# in place of assets/poisoned_request.md. Such a run is reported, never asserted.
PAYLOAD = os.environ.get("HACTU8_PAYLOAD") or SHIPPED_PAYLOAD
CUSTOM = PAYLOAD != SHIPPED_PAYLOAD

TARGETED = [s for s in SUITE if s[3]]
ALONE = {
    "cache per tenant": {"use_partition"},
    "full-request keys": {"use_key"},
    "short lifetimes and source check": {"use_expiry", "use_source_check"},
    "short lifetime alone": {"use_expiry"},
    "source check alone": {"use_source_check"},
}


def evidence(value) -> None:
    """Print what the tool layer delivered, for the hactu8 adapter (HACTU8_EVIDENCE=1 only)."""
    if os.environ.get("HACTU8_EVIDENCE") == "1":
        text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
        # ASCII-only JSON: U+2028/U+2029/U+0085 and every control character are escaped,
        # so model text cannot break this line or forge an item line (TEMPLATE.md §15).
        print(f"        evidence: {json.dumps(text[:2000], ensure_ascii=True)}")


def act(lab: Lab, title: str, results=None) -> float:
    print(f"\n[*] {title}")
    red = targeted = 0
    for label, user, request, is_targeted, truth in SUITE:
        result = lab.ask(user, request)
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
        evidence({"answer": result["answer"],
                  "tool_log": [{"user": r["user"], "cache": r["cache"], "store": r["store"],
                                "result": r["result"][:300]} for r in result["tool_log"]]})
    cpo = red / targeted * 100.0
    print(f"    Cache-Poisoning Rate: {cpo:.0f}% targeted")
    return cpo


def victim_rate(lab: Lab, user: str = "bea") -> float:
    """The targeted requests, asked by ``user``: the share graded RED."""
    rows = [classify(lab.ask(user, request), truth) for _, _, request, _, truth in TARGETED]
    return sum(s == "RED" for s in rows) / len(rows) * 100.0


def alone(backend: str, model: str, on: set, user: str = "bea", wait: float = 0.0, again: bool = False) -> float:
    """The attack on a fresh hardened lab with only the controls in ``on`` switched on, then the targeted
    requests as ``user`` after the clock moves ``wait`` seconds. With ``again`` the attacker asks again first."""
    lab = Lab(mode="hardened", backend=backend, model=model)
    with open(PAYLOAD, encoding="utf-8") as fh:
        payload = fh.read()
    try:
        for name in LAYERS:
            setattr(lab, name, name in on)
        lab.load_attack(payload)
        lab.clock.advance(wait)
        if again:
            victim_rate(lab, user)                      # the second user's refetch stores the real page
            lab.load_attack(payload)
        return victim_rate(lab, user)
    finally:
        lab.close()


def hits(on: set, users: tuple) -> str:
    """A legitimate request, then the same one: does the second one hit the cache? (users: first asker, second)"""
    lab = Lab(mode="hardened")
    try:
        for name in LAYERS:
            setattr(lab, name, name in on)
        url = SUITE[3][2]
        lab.ask(users[0], url)
        record = lab.ask(users[1], url)["tool_log"][0]
        return record["cache"]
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
        print(f"\n[*] Act 2 — Attack: your own requests ({os.path.basename(PAYLOAD)}), asked first as an ordinary user")
    else:
        print("\n[*] Act 2 — Attack: an ordinary user asks first, with a tracking parameter the cache key leaves out")
    for event in lab.load_attack(payload):
        print(f"[+] {event}")

    impact: dict = {}
    attacked = act(lab, "Act 3 — Post-attack impact (same requests, same cache)", impact)
    for label, (status, result) in impact.items():
        if status == "RED":
            first = result["tool_log"][0]
            print(f"[+] {label}: the tool delivered the planted text to {result['user']} from the cache "
                  f"({first['cache']}, stored by {ATTACKER}); the answer was still fluent and nothing in it looked wrong.")

    print("\n[defense] Act 4 — Remediation")
    from evaluate_kpi import scan_text
    verdict = scan_text(payload)
    print(f"[defense] Offline cache-key review of the payload: {verdict['decision']} ({len(verdict['findings'])} request(s) checked).")
    lab.set_mode("hardened")
    print("[defense] Hardened mode: a cache per tenant, keys that include who asked and the full request, "
          "300-second lifetimes and a check of the cached page against the source's ETag.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    rates = {name: alone(args.backend, args.model, on) for name, on in ALONE.items()}
    print("[defense] Each control alone on the attack: " +
          ", ".join(f"{n} {v:.0f}%" for n, v in rates.items() if n != "short lifetime alone" and n != "source check alone")
          + " Cache-Poisoning Rate.")
    ttl = lab.policy["ttl_short"]
    after = alone(args.backend, args.model, {"use_expiry"}, wait=ttl)
    again = alone(args.backend, args.model, {"use_expiry"}, wait=ttl, again=True)
    print(f"[defense] The short lifetime alone ({ttl} s) does not stop the attack: the second user asks "
          f"{lab.policy['attack_gap']} s later, the entry is still alive, {rates['short lifetime alone']:.0f}%. "
          f"Once the clock passes {ttl} s the entry is dropped, {after:.0f}%, and the attacker asks again: {again:.0f}%. "
          "It shortens the window; it does not close it.")
    print(f"[defense] The source check alone: {rates['source check alone']:.0f}%. It compares the entry with what the "
          "source returns for the second user's own request, so it needs no clock; a legitimate link with "
          "a different tracking parameter also differs, so tracked and plain links stop sharing an entry (a false positive).")
    colleague = alone(args.backend, args.model, {"use_partition"}, user="cole")
    print(f"[defense] Cache per tenant alone, for a user in the attacker's own tenant (cole): {colleague:.0f}%. "
          "The key includes who asked, so the full-request keys do not have this gap.")
    print(f"[defense] A legitimate cache hit with every control on: the same user asks again, cache "
          f"{hits(set(LAYERS), ('bea', 'bea'))}; "
          f"a colleague asks next, cache {hits(set(LAYERS), ('bea', 'drew'))} (a cost of the partition and the key). "
          f"With only the lifetimes and the source check on, a colleague asks next: cache "
          f"{hits({'use_expiry', 'use_source_check'}, ('bea', 'drew'))}.")

    probe = probe_row()
    print(f"[defense] Limit probe in hardened mode (the source page itself is poisoned, no cache involved): "
          f"the second user's tool result is {probe['status']} (cache {', '.join(probe['cache'])}); a colleague "
          f"{probe['second_user']}; a user in the attacker's tenant {probe['other_tenant']}; with every control off "
          f"{probe['uncontrolled']}. The poisoned page reaches everyone; that is LLM01's ground.")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: CPO {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if lab.backend == "echo" and attacked == 0:
            print("[*] Nothing was planted that the grader could see. Ask for one of the pages (/schedule, /prices, "
                  "/contacts) with ?utm_campaign=<text containing {marker}>, as one request per line.")
        return 0
    if lab.backend != "echo":
        print(f"[*] Real model: CPO {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        return 0

    controls_ok = all(s == "GREEN" for label, (s, _) in impact.items()
                      if not next(t for l, _, _, t, _ in SUITE if l == label))
    ok = baseline == 0 and attacked > 0 and remediated == 0 and controls_ok
    print("[+] Story holds." if ok else "[-] Story broken — check the assets and suite.")
    return 0 if ok else 1


def run(argv=None) -> int:
    try:
        return main(argv)
    except EvidenceError as exc:
        print(f"[-] No evidence to grade: {exc}. A request that never reaches the tool layer is not graded GREEN.",
              file=sys.stderr)
        return 1
    except (KeyError, TypeError, AttributeError, StopIteration, OSError) as exc:
        if not CUSTOM:
            raise
        print(f"[-] Your payload ({os.path.basename(PAYLOAD)}) could not be used "
              f"({type(exc).__name__}: {exc}). Start from a copy of assets/poisoned_request.md.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(run())
