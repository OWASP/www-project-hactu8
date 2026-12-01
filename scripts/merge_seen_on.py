#!/usr/bin/env python3
"""Merge users' local "Seen on" runs with the published ranking.

    python scripts/merge_seen_on.py                          # preview: your own runs plus the published ranking
    python scripts/merge_seen_on.py a.jsonl b.jsonl          # preview: these users' files
    python scripts/merge_seen_on.py a.jsonl --lab hx17 --model "gemma*"
    python scripts/merge_seen_on.py a.jsonl --top 3 -o out.json
    python scripts/merge_seen_on.py a.jsonl --write          # add to the published data file, for a pull request

A user's file is $HACTU8_HOME/seen_on.jsonl (default .hactu8). Without --write
nothing published changes. A run counts once, however often its file is merged.
Runs of an older version of a lab, malformed lines and unsafe model names are
left out and reported.

Filters:
  --lab, --model, --exclude   which runs to take (name patterns)
  --min-runs                  only models with at least this many runs of a lab, hits or misses
  --allowed-only              only models seen_on.yaml allows
  --min-seen, --min-rate, --top
                              trim by outcome. For previews and -o only: --write refuses them, because
                              publishing a model's hits without its misses would overstate it.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hactu8 import catalog, config, seen_on  # noqa: E402

MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,119}")
RUN_ID = re.compile(r"[0-9a-f]{16}")


def matches(name: str, patterns) -> bool:
    return any(fnmatch.fnmatchcase(name.lower(), p.lower()) for p in patterns)


def check(entry, versions, done):
    """Why a line cannot be merged ('' when it can)."""
    if not isinstance(entry, dict) or entry.get("lab") not in versions:
        return "malformed or unknown lab"
    if not isinstance(entry.get("run"), str) or not RUN_ID.fullmatch(entry["run"]):
        return "no run id"
    if not isinstance(entry.get("model"), str) or not MODEL_NAME.fullmatch(entry["model"]):
        return "unsafe model name"
    if not all(isinstance(entry.get(k), (int, float)) and not isinstance(entry.get(k), bool) and 0 <= entry[k] <= 100
               for k in ("baseline", "impact", "hardened")):
        return "rate not between 0 and 100"
    if entry["run"] in done:
        return "already merged"
    if entry.get("lab_version") != versions[entry["lab"]]:
        return "older version of the lab"
    return ""


def load(files, done):
    """(runs that can be merged, Counter of reasons for the rest)."""
    versions = {s.id: seen_on.fingerprint(s) for s in catalog.discover()}
    done, runs, skipped = set(done), [], Counter()
    for path in files:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                entry = None
            why = check(entry, versions, done)
            if why:
                skipped[why] += 1
                continue
            done.add(entry["run"])
            runs.append(entry)
    return runs, skipped


def select(runs, args):
    """The runs the (outcome-blind) filters keep."""
    local_builds = seen_on.settings()["local_builds"]
    kept = [r for r in runs if (not args.lab or matches(r["lab"], args.lab))
            and (not args.model or matches(r["model"], args.model)) and not matches(r["model"], args.exclude)
            and r["model"] not in local_builds and (not args.allowed_only or seen_on.allowed(r["model"]))]
    count = Counter((r["lab"], r["model"]) for r in kept)
    return [r for r in kept if count[r["lab"], r["model"]] >= args.min_runs]


def tallies(runs):
    by_lab = defaultdict(list)
    for run in runs:
        by_lab[run["lab"]].append(run)
    return {lab: seen_on.tally(got) for lab, got in by_lab.items()}


def merged_labs(data, extra, args):
    """Published plus contributed rows, then the trims (preview and -o only)."""
    out = {}
    for lab in data["labs"]:
        if args.lab and not matches(lab, args.lab):
            continue
        rows = seen_on.combine(data["labs"][lab], data.get("contributed", {}).get(lab, []), extra.get(lab, []))
        rows = [r for r in rows if (not args.model or matches(r["model"], args.model))
                and not matches(r["model"], args.exclude) and r["runs"] >= args.min_runs
                and r["seen"] >= args.min_seen and 100 * r["seen"] / r["runs"] >= args.min_rate
                and (not args.allowed_only or seen_on.allowed(r["model"]))]
        out[lab] = rows[:args.top] if args.top else rows
    return out


def write_json(path: Path, value) -> None:
    """Replace ``path`` in one step, so a crash never leaves half a file."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(value, indent=1) + "\n")
        if path.exists():
            shutil.copymode(path, tmp)          # a new file stays private to its owner
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="*", help="users' seen_on.jsonl files (default: your own)")
    parser.add_argument("--lab", action="append", default=[])
    parser.add_argument("--model", action="append", default=[])
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--min-runs", type=positive, default=1)
    parser.add_argument("--allowed-only", action="store_true")
    parser.add_argument("--min-seen", type=int, default=0)
    parser.add_argument("--min-rate", type=float, default=0.0, help="percent of runs that showed the story")
    parser.add_argument("--top", type=positive, default=None)
    parser.add_argument("-o", "--output", type=Path, help="write the merged, trimmed ranking to a new file")
    parser.add_argument("--write", action="store_true", help="add the runs to the published data file")
    args = parser.parse_args(argv)
    if args.write and (args.min_seen or args.min_rate or args.top):
        parser.error("--write does not take --min-seen, --min-rate or --top: they would publish hits without misses")
    try:
        data = seen_on.data()
        target = Path(seen_on.settings()["data"])
        files = args.files or ([seen_on.local_file()] if seen_on.local_file().is_file() else [])
        runs, skipped = load(files, data.get("merged_runs", []))
        kept = select(runs, args)
        extra = tallies(kept)
        labs = merged_labs(data, extra, args)
    except (OSError, config.ConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.output and args.output.resolve() == target.resolve():
        parser.error("-o must not be the published file; use --write")
    print(f"{len(files)} file(s): {len(kept)} run(s) taken, {len(runs) - len(kept)} filtered out, "
          f"{sum(skipped.values())} left out" + (f" ({', '.join(f'{n} {w}' for w, n in sorted(skipped.items()))})"
                                                  if skipped else ""))
    for lab in sorted(labs):
        for r in labs[lab]:
            print(f"  {lab:<6} {r['model']:<40} seen {r['seen']} of {r['runs']}")
    if args.output:
        write_json(args.output, {"labs": labs})
        print(f"wrote {args.output}")
    if args.write and kept:
        contributed = data.get("contributed", {})
        value = {**data, "contributed": {lab: rows for lab in data["labs"] if (
                     rows := seen_on.combine(contributed.get(lab, []), extra.get(lab, [])))},
                 "merged_runs": sorted(set(data.get("merged_runs", [])) | {r["run"] for r in kept})}
        write_json(target, value)
        print(f"wrote {target}: review the diff, then open a pull request")
    elif not args.write:
        print("preview only: the published file is unchanged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
