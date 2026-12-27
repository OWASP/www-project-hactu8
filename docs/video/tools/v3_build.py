#!/usr/bin/env python3
"""Build the v3 episodes, both tracks: pictures (v3_pictures.py) then voice and video (build_video.py).

    python3 docs/video/tools/v3_build.py [--jobs 3] [--only L01 L02 ...] [--track story|direct]

Skips an episode whose video is newer than its script and boards. Output: $HACTU8_VIDEO_OUT (default
/Volumes/DockerDisk/hactu8-video-v3)/<track>/<episode>/; a log per episode in <track>/logs/. E0's pictures come from
e0_cards.py on both tracks, and a section opener's (B*.md) from section_cards.py. The story track keeps the v2 story episodes.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
VIDEO = HERE.parent
OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "/Volumes/DockerDisk/hactu8-video-v3"))


def jobs(only: list[str], tracks: list[str]) -> list[tuple[str, Path]]:
    out = []
    for track in tracks:
        scripts = sorted((VIDEO / "scripts" / "v3" / track).glob("*.md"))
        if track == "story":  # its "How a lab works" is still the shared v2 script
            scripts.insert(0, VIDEO / "scripts" / "E0-how-a-lab-works.md")
        for s in scripts:
            if only and s.name[:3] not in only and s.name[:2] not in only:
                continue
            if "{{BOARD_" in s.read_text():
                continue
            out.append((track, s))
    return out


def stale(track: str, script: Path) -> bool:
    mp4 = OUT / track / script.stem / "episode.mp4"
    if not mp4.exists():
        return True
    deps = [script] + list((VIDEO / "diagrams" / "v3").glob(f"{script.name[:3]}-*.png"))
    return any(d.stat().st_mtime > mp4.stat().st_mtime for d in deps)


V2 = Path("/Volumes/DockerDisk/hactu8-video-v2")


def seed_voice(track: str, script: Path) -> None:
    """The story track's lab scripts are v2's plus two scenes: start from v2's recorded paragraphs, renumbered to the
    v3 scenes (build_video reuses a paragraph's audio when its words are unchanged), so only new text is voiced."""
    old = V2 / script.stem / "work"
    v2s = VIDEO / "scripts" / "labs" / script.name
    if track != "story" or not old.exists() or not v2s.exists():
        return
    work = OUT / track / script.stem / "work"
    work.mkdir(parents=True, exist_ok=True)
    heads = lambda t: re.findall(r"(?m)^## Scene \d+:\s*(.+)$", t)
    new = heads(script.read_text())
    for i, name in enumerate(heads(v2s.read_text()), 1):
        if name not in new:
            continue
        j = new.index(name) + 1
        for f in old.glob(f"s{i:02d}p*"):
            dest = work / f.name.replace(f"s{i:02d}p", f"s{j:02d}p", 1)
            if not dest.exists():
                shutil.copyfile(f, dest)


def one(track: str, script: Path) -> str:
    logs = OUT / track / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log = (logs / f"{script.stem}.log").open("w")
    env = dict(os.environ, HACTU8_VIDEO_OUT=str(OUT), HACTU8_TRACK=track)
    seed_voice(track, script)
    steps = []
    if script.name.startswith("L"):
        steps.append([sys.executable, str(HERE / "v3_pictures.py"), str(script), "--track", track])
    elif script.name.startswith("E0"):
        steps.append([sys.executable, str(HERE / "e0_cards.py"), str(script), "--track", track])
    build = [sys.executable, str(HERE / "build_video.py"), str(script), "--out", str(OUT / track)]
    if script.name.startswith("B"):  # a section opener: its cards are timed from the recorded voice
        steps += [build + ["--voice-only"], [sys.executable, str(HERE / "section_cards.py"), str(script), "--track", track]]
    steps.append(build)
    for cmd in steps:
        r = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, env=env)
        if r.returncode:
            return f"FAILED {track} {script.stem} (see {log.name})"
    return f"built {track} {script.stem}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--only", nargs="*", default=[])
    ap.add_argument("--track", choices=("story", "direct"))
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.only and not jobs(a.only, [a.track] if a.track else ["story", "direct"]):
        sys.exit(f"no script matches {a.only}: give codes separated by spaces, like --only L61 L62")
    todo = [(t, s) for t, s in jobs(a.only, [a.track] if a.track else ["story", "direct"]) if a.force or stale(t, s)]
    print(f"{len(todo)} episodes to build", flush=True)
    bad = 0
    with ThreadPoolExecutor(a.jobs) as pool:
        for fut in as_completed([pool.submit(one, t, s) for t, s in todo]):
            msg = fut.result()
            print(msg, flush=True)
            bad += msg.startswith("FAILED")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
