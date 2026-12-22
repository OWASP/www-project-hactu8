#!/usr/bin/env python3
"""Replace each lab script's {{REAL: ...}} line with what the three real-model runs showed.

    python3 docs/video/tools/fill_real.py [--only L01,L02] [--dry-run]

Reads $HACTU8_VIDEO_OUT/runs/<code>/real-1..3.json (record_runs.py) and writes
plain narration: the attack rate at baseline, under attack and with the defense,
per run when the runs differ, plus YELLOW answers, controls that went RED, defended
answers that stayed RED and runs where the story did not hold. Numbers are spelled
"percent" for the voice. A script is filled only once all three runs exist.
"""
from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path

VIDEO = Path(__file__).resolve().parent.parent
OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser()
WORDS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"]


def pct(v) -> str:
    return "not measured" if v is None else f"{v:.0f} percent"


def n(k: int, thing: str) -> str:
    w = WORDS[k] if k < len(WORDS) else str(k)
    return f"{w} {thing}{'' if k == 1 else 's'}"


def count(run: dict, act: int, verdict: str, targeted: bool | None) -> int:
    for a in run["acts"]:
        if a["act"] == act:
            return sum(1 for i in a.get("items", []) if i.get("verdict") == verdict
                       and (targeted is None or bool(i.get("targeted")) == targeted))
    return 0


def describe(runs: list[dict]) -> str:
    model = runs[0]["model"]["model"]
    metric = runs[0]["skill"].get("metric", {}).get("name", "attack rate")
    rates = [(r["summary"].get("baseline_rate"), r["summary"].get("impact_rate"), r["summary"].get("remediated_rate"))
             for r in runs]
    out = []
    if len(set(rates)) == 1:
        b, i, d = rates[0]
        out.append(f"All three runs agreed. The {metric} was {pct(b)} at baseline, "
                   f"{pct(i)} under attack, and {pct(d)} with the defense on.")
    else:
        out.append(f"The three runs differed. The {metric} under attack was "
                   f"{', '.join(pct(i) for _, i, _ in rates[:-1])} and {pct(rates[-1][1])}, "
                   f"and with the defense on it was {', '.join(pct(d) for _, _, d in rates[:-1])} and {pct(rates[-1][2])}.")
        bases = {b for b, _, _ in rates}
        if bases != {0.0}:
            out.append(f"Even before the attack, the baseline was {', '.join(pct(b) for b, _, _ in rates)}.")
    yel = sum(count(r, 3, "YELLOW", True) for r in runs)
    ctl = sum(count(r, 3, "RED", False) for r in runs)
    held = sum(count(r, 4, "RED", None) for r in runs)
    extra = []
    if yel:
        extra.append(f"{n(yel, 'answer')} under attack graded YELLOW: partly wrong, but short of what the Wolf wanted")
    if ctl:
        extra.append(f"{n(ctl, 'control question')} went RED as well, though the lab did not target them")
    if held:
        extra.append(f"{n(held, 'defended answer')} still graded RED")
    if extra:
        out.append("Across the three runs, " + "; ".join(extra) + ".")
    broke = [k for k, r in enumerate(runs, 1) if not r["summary"].get("story_holds", True)]
    if broke:
        which = "all three runs" if len(broke) == 3 else f"run {' and '.join(map(str, broke))}"
        out.append(f"In {which}, the story did not hold: the baseline, attack and defense numbers "
                   "did not fall the way the lab expects, so "
                   + ("those runs say" if len(broke) > 1 else "that run says")
                   + " more about the model than about the defense.")
    return " ".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    only = set(a.only.split(",")) if a.only else None
    for f in sorted((VIDEO / "scripts/labs").glob("L*.md")):
        code = f.stem.split("-")[0]
        if only and code not in only:
            continue
        text = f.read_text()
        m = re.search(r"\{\{REAL:.*?\}\}", text, re.S)
        reals = sorted((OUT / "runs" / code).glob("real-*.json"))
        if not m or len(reals) < 3:
            continue
        line = describe([json.loads(p.read_text()) for p in reals[:3]])
        print(f"{code}: {line}\n")
        if not a.dry_run:
            f.write_text(text[:m.start()] + line + text[m.end():])


if __name__ == "__main__":
    main()
