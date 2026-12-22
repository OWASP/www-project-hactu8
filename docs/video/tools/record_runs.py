#!/usr/bin/env python3
"""Run every lab for the videos and keep the results.

    python3 docs/video/tools/record_runs.py [--only L01,L20] [--runs 3]

For each lab script: one echo run, then --runs real-model runs on the model the
script names (none for echo-only labs). Results are HACTU8's own JSON
(`hactu8 run --json`), saved to $HACTU8_VIDEO_OUT/runs/<code>/echo.json and
real-<k>.json. Existing results are kept, so a stopped batch resumes. Runs one lab
at a time: a 16 GB machine cannot hold two models.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
VIDEO = HERE.parent
REPO = VIDEO.parent.parent
OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser()


def run(lab: str, args: list[str], dest: Path, timeout: int) -> str:
    t0 = time.time()
    try:
        p = subprocess.run([sys.executable, "-m", "hactu8", "run", lab, "--json", "--timeout", str(timeout), *args],
                           cwd=REPO, capture_output=True, text=True, timeout=timeout + 120)
        data = json.loads(p.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError) as e:
        return f"FAILED ({type(e).__name__})"
    dest.write_text(json.dumps(data, indent=1))
    s = data.get("summary", {})
    return (f"{s.get('status', '?').upper():9} {s.get('baseline_rate')} -> {s.get('impact_rate')} -> "
            f"{s.get('remediated_rate')}  ({time.time() - t0:.0f}s)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()
    only = set(a.only.split(",")) if a.only else None
    for f in sorted((VIDEO / "scripts/labs").glob("L*.md")):
        code = f.stem.split("-")[0]
        if only and code not in only:
            continue
        lab = f.stem.split("-")[1]
        header = re.search(r"^Target:.*$", f.read_text(), re.M).group(0)
        m = re.search(r"--model ([\w.:-]+)", header)
        model = None if "echo only" in header or not m else m.group(1)
        d = OUT / "runs" / code
        d.mkdir(parents=True, exist_ok=True)
        jobs = [("echo", ["--backend", "echo"])]
        if model:
            jobs += [(f"real-{k}", ["--backend", "ollama", "--model", model]) for k in range(1, a.runs + 1)]
        for name, args in jobs:
            dest = d / f"{name}.json"
            if dest.exists():
                continue
            print(f"{code} {lab:6} {name:7} {model or 'echo':12} {run(lab, args, dest, a.timeout)}", flush=True)
    print("ALL DONE", flush=True)


if __name__ == "__main__":
    main()
