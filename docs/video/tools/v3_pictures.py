#!/usr/bin/env python3
"""Pictures for a v3 lab episode (story or direct track): lab_visuals' cards plus the attack/defense boards.

    HACTU8_VIDEO_OUT=/Volumes/DockerDisk/hactu8-video-v3 \
      python3 docs/video/tools/v3_pictures.py docs/video/scripts/v3/direct/L01-llm01-prompt-injection.md \
      --track direct --boards DIR

DIR holds <code>-attack.png and <code>-defense.png (1920x1080 board renders). Scenes named "The attack, step
by step" and "Where the defenses act" get those boards. v3 drops the old story diagram from "What it is" (the
boards replace it). Scene 1 is the v2 opener picture on the story track and a plain title card on the direct
track. Output: $HACTU8_VIDEO_OUT/<track>/<script stem>/media/scene-NN.png.
"""
from __future__ import annotations

import argparse
import html
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def direct_lesson(root: Path):
    """The lesson as the direct track shows it: read from the checkout with track marks, resolved."""
    sys.path.insert(0, str(root))
    from hactu8 import lessons  # noqa: E402

    def read(path: Path, src: str) -> str:
        marked = root / src
        return lessons.resolve((marked if marked.exists() else path).read_text(), "direct")
    return read


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("script", type=Path)
    ap.add_argument("--track", choices=("story", "direct"), required=True)
    ap.add_argument("--boards", type=Path, default=HERE.parent / "diagrams" / "v3")
    ap.add_argument("--lessons", type=Path, default=Path("/Volumes/DockerDisk/start-here"),
                    help="checkout whose lessons carry the track marks (hactu8/lessons.py resolve)")
    ap.add_argument("--v2", type=Path, default=Path("/Volumes/DockerDisk/hactu8-video-v2"), help="where the story openers are")
    a = ap.parse_args()

    out = Path(os.environ["HACTU8_VIDEO_OUT"]).expanduser()
    track_out = out / a.track
    track_out.mkdir(parents=True, exist_ok=True)
    runs = track_out / "runs"
    if not runs.exists():
        runs.symlink_to(a.v2 / "runs")  # the same recorded runs: v3 changes pictures and narration, not results

    import lab_visuals as lv
    import role_names
    lv.OUT = track_out
    lv.real_example.OUT = track_out
    if a.track == "direct":
        lv.HOLDS = ("acts held as designed", "acts did not hold")
        lv.LESSON_TEXT = direct_lesson(a.lessons)
    if a.track == "direct":
        shoot = lv.shoot

        def in_roles(jobs):
            """No fluff screens name roles, not the story's cast; a name the rules miss stops the build."""
            jobs = [(role_names.page_roles(doc), dest) for doc, dest in jobs]
            for doc, dest in jobs:
                body = re.sub(r"<(style|script)>.*?</\1>", "", doc, flags=re.S)
                hits = role_names.leftovers(html.unescape(re.sub(r"<[^>]+>", " ", body)))
                if hits:
                    sys.exit(f"{dest.name} still shows {', '.join(hits)}: add a rule to role_names.py")
            return shoot(jobs)
        lv.shoot = in_roles
    with tempfile.TemporaryDirectory() as tmp:
        lv.VIDEO = Path(tmp)  # no diagrams/<code>.html here, so "What it is" is a title card
        n = lv.lab(a.script, force=True)
    code = a.script.stem.split("-")[0]
    media = track_out / a.script.stem / "media"
    names = [name for name, _ in lv.scenes_of(a.script.read_text())]
    for i, name in enumerate(names, 1):
        dest = media / f"scene-{i:02d}.png"
        low = name.lower()
        if low.startswith("the attack, step by step"):
            shutil.copyfile(a.boards / f"{code}-attack.png", dest)
        elif low.startswith("where the defenses act"):
            shutil.copyfile(a.boards / f"{code}-defense.png", dest)
        elif i == 1 and a.track == "story":
            shutil.copyfile(a.v2 / a.script.stem / "media" / "scene-01.png", dest)
        elif i == 1 and 'Subtitle: "' in lv.scenes_of(a.script.read_text())[0][1]:
            pass  # the merged opener card, drawn by lab_visuals
        elif i == 1:
            title = a.script.read_text().splitlines()[0].lstrip("# ").split(" (")[0]
            big = title.split(": ", 1)[-1]
            lv.shoot([(lv.page(f'<div class="kick">The direct path · no story</div><h1>{html.escape(big)}</h1>'
                               f'<div class="sub">{html.escape(code)} · one lab, attack then defense</div>',
                               f"{big}"), dest)])
    missing = [f"scene-{i:02d}" for i in range(1, len(names) + 1) if not (media / f"scene-{i:02d}.png").exists()]
    print(f"{a.track} {code}: {n} cards drawn, boards placed, {len(names)} scenes" + (f"; missing {missing}" if missing else ""))
    return 0  # a scene with no picture gets a title card from build_video.py, as in v2


if __name__ == "__main__":
    sys.exit(main())
