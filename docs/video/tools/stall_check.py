#!/usr/bin/env python3
"""Report whether each video batch job is alive and still making progress.

    python3 docs/video/tools/stall_check.py

For each job: is its process running, when did it last write a result, and is it
STALLED (alive, nothing new for longer than its limit) or DEAD (not running, work
left). The loop restarts a job only when that would move it forward: all three
jobs skip finished work, so a restart resumes where it stopped.
"""
from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path

OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser()
VIDEO = Path(__file__).resolve().parent.parent

# name, process pattern, folder of results, glob, stall limit in minutes
JOBS = [
    ("lab runs", "record_runs.py", OUT / "runs", "*/*.json", 30),   # one real run is about 5 min
    ("story pictures", "gen_images", OUT / "art/shots", "*.png", 15),
    ("builds", "build_video.py", OUT, "*/work/*.mp3", 15),
    ("driver", "advance.py", OUT / "logs", "*.log", 90),  # loops every 2 min; a long build holds it
]


def alive(pattern: str) -> bool:
    return subprocess.run(["pgrep", "-f", pattern], capture_output=True).returncode == 0


def main() -> None:
    now = time.time()
    for name, pat, folder, glob, limit in JOBS:
        files = list(folder.glob(glob)) if folder.exists() else []
        last = max((f.stat().st_mtime for f in files), default=0)
        age = (now - last) / 60 if last else float("inf")
        run = alive(pat)
        state = ("STALLED" if age > limit else "ok") if run else "not running"
        print(f"{name:15} {state:11} {len(files):4} files, last {age:5.0f} min ago")
    labs = len(list((VIDEO / "scripts/labs").glob("L*.md")))
    done = sum(1 for d in (OUT / "runs").iterdir() if d.is_dir()) if (OUT / "runs").exists() else 0
    print(f"labs started   {done}/{labs}")
    import shutil
    for label, path in (("internal disk", Path.home()), ("video drive", OUT.resolve())):
        free = shutil.disk_usage(path).free / 2**30
        print(f"{label:14} {free:6.1f} GB free" + ("  LOW: move or clear files" if free < 5 else ""))
    sw = subprocess.run(["sysctl", "-n", "vm.swapusage"], capture_output=True, text=True).stdout
    used = float(re.search(r"used = ([\d.]+)M", sw).group(1)) / 1024 if "used" in sw else 0
    print(f"swap used      {used:6.1f} GB" + ("  HIGH: swap is filling the internal disk" if used > 6 else ""))
    a = subprocess.run(["pmset", "-g", "assertions"], capture_output=True, text=True).stdout
    print("awake hold     " + ("yes" if "caffeinate" in a else "NO: the Mac may sleep"))


if __name__ == "__main__":
    main()
