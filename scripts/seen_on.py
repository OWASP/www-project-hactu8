#!/usr/bin/env python3
"""Rebuild the "Seen on" results from recorded sweeps; keep lessons and READMEs free of model names.

    python scripts/seen_on.py --sweeps <dir>   # rebuild the data file
    python scripts/seen_on.py --lessons        # put the pointer in every lesson and README example
    python scripts/seen_on.py --check          # exit 1 when a lesson or README differs

Everything that changes over time is in seen_on.yaml: which sweeps count, which
labs a sweep is stale for, and which models a deployment allows. The data keeps
every model; restrictions apply when a list is shown.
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

def summaries(sweeps: Path):
    cfg = seen_on.settings()
    for sweep in cfg["sweeps"]:
        stale = set(sweep.get("stale") or [])
        for path in sorted((sweeps / sweep["dir"]).glob("*/run*/results/*.json")):
            doc = json.loads(path.read_text(encoding="utf-8"))
            lab, summary = doc["skill"]["id"], doc.get("summary", {})
            if "live" in doc or lab in stale or summary.get("status") == "error" \
                    or doc["model"].get("backend") != "ollama" or summary.get("impact_rate") is None \
                    or doc["model"]["model"] in cfg["local_builds"]:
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
        labs[skill.id] = rows
    return {"echo_only": seen_on.settings()["echo_only"],
            "rule": "baseline 0%, attack above 0%, 0% with the defense on; each run counted",
            "sweeps": {s["dir"]: str(s["commit"]) for s in seen_on.settings()["sweeps"] if (sweeps / s["dir"]).is_dir()},
            "labs": labs}


def placed(text: str, block: str) -> str:
    """``text`` with its "Seen on" block replaced, or inserted at the top of "Try it"."""
    text = re.sub(rf"(?ms)^{re.escape(seen_on.START)}.*?(?=^Run all four acts )", "", text, count=1)
    head, mark, rest = text.partition("## Try it\n\n")
    if not mark:
        raise SystemExit("lesson has no 'Try it' section")
    return f"{head}{mark}{block}\n\n{rest}"


EXAMPLE = re.compile(r"(?m)^(python run_demo\.py --backend ollama --model )\S+ *# local Ollama.*$")


def with_example(text: str, lab: str) -> str:
    """The README's local Ollama example, naming no model."""
    return EXAMPLE.sub(rf"\g<1>MODEL   # local Ollama; MODEL from: python -m hactu8 seen {lab}", text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sweeps", type=Path)
    parser.add_argument("--lessons", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.sweeps:
        target = Path(seen_on.settings()["data"])
        target.write_text(json.dumps(build(args.sweeps), indent=1) + "\n", encoding="utf-8")
        print(f"wrote {target}")
        if not args.lessons and not args.check:
            return 0
    wrong = []
    for skill in catalog.discover():
        for path, change in ((Path(skill.skill_dir) / "LESSON.md", lambda t: placed(t, seen_on.pointer(skill.id))),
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
