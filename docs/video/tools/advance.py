#!/usr/bin/env python3
"""Move every episode one step on, as far as its inputs allow. Safe to run again at any time.

    python3 docs/video/tools/advance.py

1. Fill {{REAL}} lines for labs whose three real-model runs exist (fill_real.py).
2. Draw missing lab scene pictures (lab_visuals.py; the real-model card once three runs exist).
3. Build every episode whose script has no {{REAL}} left and whose video is missing or older than
   its script or pictures (build_video.py; the voice-over is cached per paragraph, so a build
   only renders what changed). One build at a time; a failure is reported and skipped.
4. Write the YouTube upload sheets (handoff.py).
Prints one line per step; the long logs go to $HACTU8_VIDEO_OUT/logs/.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
VIDEO = HERE.parent
REPO = VIDEO.parent.parent
OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser()
sys.path.insert(0, str(HERE))
from build_video import export_name, parse  # noqa: E402

LOGS = OUT / "logs"


def run(name: str, args: list[str], timeout: int = 3600) -> bool:
    LOGS.mkdir(parents=True, exist_ok=True)
    with (LOGS / f"{name}.log").open("a") as log:
        log.write(f"\n=== {time.strftime('%F %T')} {' '.join(args)}\n")
        log.flush()
        try:
            return subprocess.run([sys.executable, *args], cwd=REPO, stdout=log, stderr=log, timeout=timeout).returncode == 0
        except subprocess.TimeoutExpired:
            return False


def main() -> None:
    run("fill_real", [str(HERE / "fill_real.py")])
    run("lab_visuals", [str(HERE / "lab_visuals.py")])
    scripts = sorted((VIDEO / "scripts/story").glob("S*.md")) + sorted((VIDEO / "scripts").glob("E0-*.md")) \
        + sorted((VIDEO / "scripts/labs").glob("L*.md"))
    built, failed, waiting, todo = [], [], [], []
    for f in scripts:
        code = f.stem.split("-")[0]
        if "{{REAL" in f.read_text():
            waiting.append(code)
            continue
        title, _ = parse(f)
        exp = OUT / "export" / f"{export_name(code, title)}.mp4"
        media = OUT / f.stem / "media"
        newest = max([f.stat().st_mtime] + [p.stat().st_mtime for p in media.glob("scene-*")] if media.exists()
                     else [f.stat().st_mtime])
        if exp.exists() and exp.stat().st_mtime >= newest:
            continue
        todo.append((code, f))
    # Two builds side by side: edge-tts is network-bound, so the second hides the first's waits.
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(1) as pool:  # two builds pushed the 16 GB Mac into swap beside Ollama
        for (code, _), ok in zip(todo, pool.map(lambda t: run(f"build-{t[0]}", [str(HERE / "build_video.py"), str(t[1])],
                                                              timeout=5400), todo)):
            (built if ok else failed).append(code)
    run("handoff", [str(HERE / "handoff.py")])
    print(f"built {len(built)} {' '.join(built)}".rstrip())
    print(f"failed {len(failed)} {' '.join(failed)}  (see {LOGS}/build-<code>.log)" if failed else "failed 0")
    print(f"waiting for real-model runs: {len(waiting)}")


if __name__ == "__main__":
    main()
