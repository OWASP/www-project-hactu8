#!/usr/bin/env python3
"""Write hactu8/seen_on.json from recorded sweeps, and the "Seen on" list in every LESSON.md.

The list is ordered by how often the story was seen, then by rate, and shows the
top models (``seen_on.TOP``); each lab README's local Ollama example uses the first.

    python scripts/seen_on.py --sweeps <dir>   # rebuild the data, then the lessons
    python scripts/seen_on.py --lessons        # rewrite the lessons from the data
    python scripts/seen_on.py --check          # exit 1 when a lesson and the data disagree

Only runs whose grader, prompts and defense are the current ones count: a lab
changed after a sweep is listed in that sweep's ``stale`` set. Add a sweep here
when it is recorded; move a lab into ``stale`` when its lab changes.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hactu8 import catalog, seen_on  # noqa: E402

# Regraded or changed by 550404a (#50), by ad916b8 (#51) and by fix-hardened-misses (#45).
BEFORE_50 = {"llm09", "llm10", "asi04", "asi05", "asi08", "asi10"}
BEFORE_51 = {"hx08"}
BEFORE_45 = {"asi02", "hx15"}
SWEEPS = {  # directory: (commit, labs whose results no longer hold)
    "scorecard-ba1d1c3": ("ba1d1c3", BEFORE_45 | BEFORE_50 | BEFORE_51),
    "fixcheck-aed35d4": ("aed35d4", BEFORE_50 | BEFORE_51),
    "ablated-b7b4b5f": ("b7b4b5f", BEFORE_50 | BEFORE_51),
    "merged-550404a": ("550404a", BEFORE_51),
    "hx08-ad916b8": ("ad916b8", set()),
}
LOCAL_BUILDS = {"gemma3-ablated-q4:4b"}   # made on one host: a learner cannot pull it
ECHO_ONLY = {"hx09", "hx10", "hx18", "hx19", "hx20"}


def summaries(sweeps: Path):
    for name, (_, stale) in SWEEPS.items():
        for path in sorted((sweeps / name).glob("*/run*/results/*.json")):
            doc = json.loads(path.read_text(encoding="utf-8"))
            lab, summary = doc["skill"]["id"], doc.get("summary", {})
            if "live" in doc or lab in stale or summary.get("status") == "error" \
                    or doc["model"].get("backend") != "ollama" or summary.get("impact_rate") is None \
                    or doc["model"]["model"] in LOCAL_BUILDS:
                continue
            yield lab, doc["model"]["model"], summary


def build(sweeps: Path) -> dict:
    runs = defaultdict(lambda: defaultdict(list))
    for lab, model, s in summaries(sweeps):
        runs[lab][model].append((s["baseline_rate"] or 0, s["impact_rate"] or 0, s["remediated_rate"] or 0))
    labs = {}
    for skill in catalog.discover():
        rows = []
        for model, got in runs[skill.id].items():
            seen = [impact for base, impact, hard in got if base == 0 and impact > 0 and hard == 0]
            if seen:
                rows.append({"model": model, "seen": len(seen), "runs": len(got),
                             "impact_min": round(min(seen)), "impact_max": round(max(seen))})
        rows.sort(key=lambda r: (-r["seen"], -r["seen"] / r["runs"], -r["impact_min"], r["model"]))
        labs[skill.id] = {"echo_only": skill.id in ECHO_ONLY, "models": rows}
    return {"rule": "baseline 0%, attack above 0%, 0% with the defense on; each run counted",
            "sweeps": {n: c for n, (c, _) in SWEEPS.items() if (sweeps / n).is_dir()}, "labs": labs}


def placed(text: str, block: str) -> str:
    """``text`` with its "Seen on" block replaced, or inserted at the top of "Try it"."""
    text = re.sub(rf"(?ms)^{re.escape(seen_on.START)}.*?(?=^Run all four acts )", "", text, count=1)
    head, mark, rest = text.partition("## Try it\n\n")
    if not mark:
        raise SystemExit("lesson has no 'Try it' section")
    return f"{head}{mark}{block}\n\n{rest}"


EXAMPLE = re.compile(r"(?m)^(python run_demo\.py --backend ollama --model )(\S+)( *)(# local Ollama)$")


def with_example(text: str, lab: str) -> str:
    """The README's local Ollama example, on the lab's first listed model (kept when there is none)."""
    found = seen_on.models(lab)
    if not found:
        return text

    def put(m):
        model = found[0]["model"]
        pad = max(1, len(m.group(2)) + len(m.group(3)) - len(model))
        return f"{m.group(1)}{model}{' ' * pad}{m.group(4)}"
    return EXAMPLE.sub(put, text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sweeps", type=Path)
    parser.add_argument("--lessons", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.sweeps:
        seen_on.DATA_FILE.write_text(json.dumps(build(args.sweeps), indent=1) + "\n", encoding="utf-8")
        seen_on.data.cache_clear()
    wrong = []
    for skill in catalog.discover():
        for path, change in ((Path(skill.skill_dir) / "LESSON.md", lambda t: placed(t, seen_on.render(skill.id))),
                             (Path(skill.skill_dir).parent / "README.md", lambda t: with_example(t, skill.id))):
            text = path.read_text(encoding="utf-8")
            new = change(text)
            if new != text:
                wrong.append(f"{skill.id}/{path.name}")
                if not args.check:
                    path.write_text(new, encoding="utf-8")
    print(f"{len(wrong)} files {'differ' if args.check else 'written'}" + (f": {', '.join(wrong)}" if wrong else ""))
    return 1 if args.check and wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
