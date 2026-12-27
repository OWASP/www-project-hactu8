#!/usr/bin/env python3
"""Draw the pictures for S7, "The end of the year".

    python3 docs/video/tools/ending_cards.py

Run it after ``build_video.py --voice-only``. Scenes 3 to 6 each show a painting in two halves: the first ending is lit
for the scene's first spoken paragraph and the second for the next, timed from the recorded voice. The other scenes use
their painting as it is. Output: media/scene-NN.png, and a silent scene-NN.mp4 for the four pairs.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_video as bv  # noqa: E402
import lab_visuals as lv  # noqa: E402
from section_cards import paragraphs  # noqa: E402

STORY = Path(os.environ.get("HACTU8_VIDEO_OUT", "/Volumes/DockerDisk/hactu8-video-v3")) / "story"
SHOTS = Path("/Volumes/DockerDisk/hactu8-video-v2/art/shots")
EP = STORY / "S7-the-end-of-the-year"
PLAIN = {1: STORY / "S5-the-wolf/media/scene-01.png", 2: STORY / "S6-the-year-ahead/media/scene-01.png",
         7: SHOTS / "S7-scene-07-1.png", 8: STORY / "S6-the-year-ahead/media/scene-03.png", 9: SHOTS / "S7-scene-09-2.png"}
PAIRS = {3: ("S7-scene-03-2.png", "Anyone can add a page", "Somebody signs for each page"),
         4: ("S7-scene-04-2.png", "Lamb holds every key", "Lamb asks first"),
         5: ("S7-scene-05-1.png", "A limit nobody checks", "Checked against what was agreed"),
         6: ("S7-scene-06-2.png", "Nobody tries the back door", "Ordinary locks on the back doors")}


def pair(img: Path, texts: tuple[str, str], lit: int) -> str:
    halves = "".join(
        f'<div class="h{"" if k == lit else " off"}" style="left:{k * 960}px"><p><i>{name}</i><b>{text}</b></p></div>'
        for k, (name, text) in enumerate(zip(("One ending", "Another ending"), texts)))
    return f"""<!DOCTYPE html><meta charset=utf-8><style>
body{{margin:0;width:1920px;height:1080px;overflow:hidden;background:#f6efdf url('{img.as_uri()}') center/cover;font-family:-apple-system,Helvetica,Arial,sans-serif}}
.h{{position:absolute;top:0;width:960px;height:1080px}}.off{{background:rgba(13,17,23,.68)}}
p{{position:absolute;left:90px;right:90px;bottom:62px;margin:0;padding:20px 30px 24px;border-radius:16px;background:rgba(13,17,23,.93);color:#fff}}
.off p{{opacity:.45}}i{{display:block;font-style:normal;font-size:30px;color:#ffc680;margin-bottom:6px}}b{{font-size:44px;line-height:1.2}}
</style><body>{halves}</body>"""


def main() -> int:
    media, work = EP / "media", EP / "work"
    media.mkdir(parents=True, exist_ok=True)
    for n, src in PLAIN.items():
        shutil.copyfile(src, media / f"scene-{n:02d}.png")
    for n, (img, *texts) in PAIRS.items():
        first, second = media / f"scene-{n:02d}.png", work / f"pair-{n:02d}.png"
        lv.shoot([(pair(SHOTS / img, texts, 0), first), (pair(SHOTS / img, texts, 1), second)])
        starts, total = paragraphs(work, n)
        if len(starts) != 2:
            sys.exit(f"scene {n} needs two paragraphs, one per ending; it has {len(starts)}")
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-loop", "1", "-t", f"{starts[1]:.3f}", "-i", str(first),
                        "-loop", "1", "-t", f"{total - starts[1]:.3f}", "-i", str(second), "-filter_complex",
                        f"[0]fps={bv.FPS},setsar=1[a];[1]fps={bv.FPS},setsar=1[b];[a][b]concat=n=2,format=yuv420p",
                        "-c:v", "libx264", "-crf", "18", str(media / f"scene-{n:02d}.mp4")], check=True)
        print(f"scene {n}: second ending at {starts[1]:.1f} s of {total:.1f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
