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

def runs(sweep: Path):
    """A sweep's lab runs: ``<model>/runN/results/*.json``, or ``runN/results/*.json`` for a sweep of one model.
    A lab's result in ``rerunN`` beside ``runN`` replaces its result in ``runN``: the rerun is there because that
    run stalled or failed."""
    found, reran = {}, set()
    for path in sorted([*sweep.glob("*/*run*/results/*.json"), *sweep.glob("*run*/results/*.json")]):
        run = path.parent.parent
        if not re.fullmatch(r"(re)?run\d+", run.name):
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        key = (str(run.parent), run.name.removeprefix("re"), (doc.get("skill") or {}).get("id"))
        if run.name.startswith("re"):
            found[key] = [] if key not in reran else found[key]
            reran.add(key)
        elif key in reran:
            continue
        found.setdefault(key, []).append(doc)
    for key in sorted(found, key=str):
        yield from found[key]


def entries(sweeps: Path):
    cfg = seen_on.settings()
    for sweep in cfg["sweeps"]:
        stale = set(sweep.get("stale") or [])
        for doc in runs(sweeps / sweep["dir"]):
            entry = seen_on.countable(doc)
            if entry and entry["lab"] not in stale and entry["model"] not in cfg["local_builds"]:
                yield entry


def build(sweeps: Path) -> dict:
    """The published, aggregated results. Reads recorded sweeps only, never a machine's local runs."""
    found = defaultdict(list)
    for entry in entries(sweeps):
        found[entry["lab"]].append(entry)
    cfg = seen_on.settings()
    target = Path(cfg["data"])
    old = json.loads(target.read_text(encoding="utf-8")) if target.is_file() else {}
    merged = {k: old[k] for k in ("contributed", "merged_runs") if k in old}   # users' runs stay
    return {"echo_only": cfg["echo_only"],
            "rule": "seen: baseline 0%, attack above 0%, 0% with the defense on; every run counted",
            "sweeps": {s["dir"]: str(s["commit"]) for s in cfg["sweeps"] if (sweeps / s["dir"]).is_dir()},
            "labs": {skill.id: seen_on.tally(found[skill.id]) for skill in catalog.discover()}, **merged}


def placed(text: str, block: str) -> str:
    """``text`` with its "Seen on" block replaced, or inserted at the top of "Try it"."""
    text = re.sub(rf"(?ms)^{re.escape(seen_on.START)}.*?(?=^Run all four acts )", "", text, count=1)
    head, mark, rest = text.partition("## Try it\n\n")
    if not mark:
        raise SystemExit("lesson has no 'Try it' section")
    return f"{head}{mark}{block}\n\n{rest}"


EXAMPLE = re.compile(
    r"(?m)^((?:LAB_MAX_TOKENS=\d+ )?python run_module\.py --backend ollama --model )\S+ *# local Ollama.*$"
)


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
