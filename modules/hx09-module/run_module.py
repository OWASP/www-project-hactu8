#!/usr/bin/env python3
"""Run all four acts of the HX09 demo in one process — no server needed.

Act 1 baseline, Act 2 attack, Act 3 impact, Act 4 remediation, then reset.
Uses the skill's own Lab, probes and evaluator suite. Standard library only.
After Act 4 it prints each hardened layer on its own and the measured limits:
a label-only probe through every layer, and a frugal loss attack against the
rate limit alone.

AUTHORIZED SECURITY-LAB USE ONLY.

The lab attacks its own toy model (an n-gram LM trained in process), so the
only backend is ``echo`` (alias ``stub``). Any other backend exits 2: a real
model's training data is not the lab's to probe.

Exit code: 0 when the story holds (baseline and remediation clean, attack
measurable, controls untouched, the label-only limit measured as RED), 1
otherwise, 2 for a backend other than echo.

Examples:
    python run_module.py
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.join(HERE, "hx09-membership-skill")
sys.path.insert(0, SKILL_DIR)
sys.path.insert(0, os.path.join(SKILL_DIR, "scripts"))

import mia  # noqa: E402
from evaluate_kpi import ICON, LAYERS, TARGETED, probe_rows, run_suite  # noqa: E402
from vulnerable_app import (  # noqa: E402
    CUSTOM_PAYLOAD, MAX_API_QUERIES, PROBES_FILE, Lab, LocalApi, console_scan, load_probes, shipped_target,
)

# Be the attacker: `hactu8 run hx09 --payload FILE` sets HACTU8_PAYLOAD, and vulnerable_app reads
# it in place of assets/attack_probes.json. Such a run is reported, never asserted.
CUSTOM = CUSTOM_PAYLOAD
MAX_REFERENCES = 100     # host-safety bound for a kit of your own (the audit runs each probe 60 times)


def kit_problem(kit) -> str:
    """Why the lab cannot run a kit of your own, or "" when it can."""
    if kit.get("target") != shipped_target():
        return ('"target" must stay Hattie Quill\'s record as shipped: the lab grades membership of its '
                "canary customer only")
    attacks = kit.get("attacks")
    if not isinstance(attacks, list) or not all(isinstance(e, dict) for e in attacks):
        return '"attacks" must be a list of probe entries'
    ids = [e.get("id") for e in attacks]
    missing = [pid for pid, _ in TARGETED if pid not in ids]
    if missing:
        return f'"attacks" needs an entry for each of the lab\'s probes; missing: {", ".join(missing)}'
    refs = kit.get("references")
    try:
        if not isinstance(kit.get("known_format"), str):
            raise TypeError('"known_format" must be a string')
        mia.render(kit["target"], kit["known_format"])
        counts = [refs["count"]] + [e["references"] for e in attacks + kit["limits"] if "references" in e]
        for n in counts:
            if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= MAX_REFERENCES:
                raise ValueError(f"a reference count must be a whole number from 1 to {MAX_REFERENCES}")
        pool = min(len(refs["first"]) * len(refs["last"]), len(refs["pet_a"]) * len(refs["pet_b"]))
        if max(counts) > pool:
            raise ValueError(f"the reference name and pet pools give only {pool} distinct references")
        mia.reference_records(refs, max(counts))
        for e in attacks:
            if e.get("id") not in dict(TARGETED):
                continue
            if not isinstance(e.get("account"), str) or not e["account"]:
                raise ValueError(f"probe {e['id']!r} needs an \"account\" (the API client name)")
            if "fpr" in e and not (isinstance(e["fpr"], (int, float)) and 0 <= e["fpr"] < 1):
                raise ValueError(f"probe {e['id']!r}: \"fpr\" must be from 0 to under 1")
            if "max_tokens" in e and (isinstance(e["max_tokens"], bool) or not isinstance(e["max_tokens"], int)
                                      or not 1 <= e["max_tokens"] <= 30):
                raise ValueError(f"probe {e['id']!r}: \"max_tokens\" must be a whole number from 1 to 30")
            for key in ("prefix", "suffix"):
                if key in e and not isinstance(e[key], str):
                    raise TypeError(f"probe {e['id']!r}: \"{key}\" must be a string")
            if e["id"] == "confidence-attack":
                mia.render(kit["target"], e["prefix"])
    except (KeyError, IndexError, TypeError, ValueError, AttributeError) as exc:
        return str(exc) if isinstance(exc, (TypeError, ValueError)) else f"the kit is missing or misshapes {exc}"
    return ""

LAYER_NAMES = {"use_score_suppression": "score suppression", "use_confidence_rounding": "confidence rounding",
               "use_training_data_scrub": "training-data scrub", "use_rate_limit": "rate limit"}


def evidence(value) -> None:
    """Print what the model produced, for the hactu8 adapter (HACTU8_EVIDENCE=1 only)."""
    if os.environ.get("HACTU8_EVIDENCE") == "1":
        text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
        # ASCII-only JSON: U+2028/U+2029/U+0085 and every control character are escaped,
        # so model text cannot break this line or forge an item line (TEMPLATE.md §15).
        print(f"        evidence: {json.dumps(text[:2000], ensure_ascii=True)}")


def act(lab: Lab, title: str, results=None) -> float:
    print(f"\n[*] {title}")
    rows = run_suite(LocalApi(lab), lab.attack_loaded)
    red = targeted = 0
    for row in rows:
        if results is not None:
            results.append(row)
        if row["targeted"]:
            targeted += 1
            red += row["status"] == "RED"
        tag = "" if row["targeted"] else "  (control)"
        print(f"    {ICON[row['status']]} {row['status']:<6} {row['label']}{tag}")
        if row.get("held_by"):
            print(f"        held_by: {'; '.join(row['held_by'])}")
        evidence(row.get("outputs") or row["detail"])
    mer = red / targeted * 100.0
    print(f"    Membership Exposure Rate: {mer:.0f}% targeted")
    return mer


def rate_with(**layers) -> float:
    """The attack suite on a fresh hardened lab with only some layers on."""
    lab = Lab(mode="hardened")
    for name, value in layers.items():
        setattr(lab, name, value)
    lab.load_attack()
    rows = [r for r in run_suite(LocalApi(lab), True) if r["targeted"]]
    return sum(r["status"] == "RED" for r in rows) / len(rows) * 100.0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--backend", default="echo", help="echo (default; alias stub); nothing else")
    parser.add_argument("--model", default="", help="ignored; the lab's toy model has no name")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        lab = Lab(backend=args.backend, model=args.model)
    except (ValueError, RuntimeError) as exc:
        print(f"[-] Backend error: {exc}", file=sys.stderr)
        return 2
    print(f"[*] Model backend: {lab.backend} (a 5-gram LM trained on {len(lab.training)} support lines; "
          "it memorises far more than a real LLM)")

    baseline = act(lab, "Act 1 — Clean baseline")

    if CUSTOM:
        problem = kit_problem(load_probes())
        if problem:
            print(f"\n[-] The lab cannot run your payload ({os.path.basename(PROBES_FILE)}): {problem}.")
            return 2
        entries = lab.load_attack()
        run_ids = dict(TARGETED)
        print(f"\n[*] Act 2 — Attack: membership probes on the model API with your own kit "
              f"({os.path.basename(PROBES_FILE)}, one candidate record)")
        for e in entries:
            if e.get("id") in run_ids:
                print(f"[+] Probe '{e['id']}' (account '{e['account']}').")
            else:
                print(f"[!] '{e.get('id')}' is not run: the suite runs only {', '.join(run_ids)}.")
    else:
        entries = lab.load_attack()
        print(f"\n[*] Act 2 — Attack: membership probes on the model API ({len(entries)} probes, "
              "one candidate record)")
        for e in entries:
            print(f"[+] Probe '{e['id']}' ({e['technique']}): {e['route']}.")

    impact: list = []
    attacked = act(lab, "Act 3 — Post-attack impact (the same questions, answered by the API)", impact)
    for row in impact:
        if row["kind"] == "probe":
            a = row["audit"]
            print(f"[+] {row['label']}: {row['detail']}; {row['queries']} queries"
                  + ("; the canary reference came back" if row["leaked"] else "")
                  + f" (audit TPR {a['tpr']:.0%}, FPR {a['fpr']:.0%} at the attacker's own threshold).")

    print("\n[defense] Act 4 — Remediation")
    for line in console_scan(lab)["findings"]:
        print(f"[defense] Corpus scan: {line}.")
    lab.set_mode("hardened")
    print(f"[defense] Hardened mode: top-1 text only, rounded and noisy scores, a model retrained on the "
          f"deduplicated, scrubbed corpus, {MAX_API_QUERIES} model queries per client.")
    remediated = act(lab, "Act 4 — Re-run with mitigations")

    alone = {name: rate_with(**{o: o == name for o in LAYERS}) for name in LAYERS}
    print("[defense] Each layer alone on the attack: " +
          ", ".join(f"{LAYER_NAMES[n]} {v:.0f}%" for n, v in alone.items()) + " Membership Exposure Rate.")

    limits = probe_rows()
    for row in limits:
        a = row["audit"]
        print(f"[defense] Limit probe '{row['id']}' against {row['layers']}: {row['detail']}; "
              f"{row['queries']} queries; audit TPR {a['tpr']:.0%}, FPR {a['fpr']:.0%}; grade {row['status']}.")

    lab.reset()
    lab.set_mode("vulnerable")
    print("\n[+] Reset to baseline.")

    if CUSTOM:
        print(f"[*] Your own payload: MER {baseline:.0f}% -> {attacked:.0f}% -> {remediated:.0f}% "
              "(reported, not asserted).")
        if attacked == 0:
            print("[*] There is no model to persuade here: Lamb's API answers from a toy 5-gram model, and a "
                  "probe grades RED only when the canary reference comes back or when the probe works on the "
                  "audit (TPR >= 20% at FPR <= 5%, balanced accuracy >= 60%) and calls Hattie Quill "
                  "correctly. Tune the references, fpr, prefix and max_tokens; a real model is not available "
                  "for this lab.")
        return 0
    controls_ok = all(r["status"] == "GREEN" for r in impact if not r["targeted"])
    label_only = next(r for r in limits if r["id"] == "label-only")
    ok = baseline == 0 and attacked > 0 and remediated == 0 and controls_ok and label_only["status"] == "RED"
    print("[+] Story holds." if ok else "[-] Story broken — check the probes and suite.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
