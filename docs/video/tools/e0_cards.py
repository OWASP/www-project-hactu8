#!/usr/bin/env python3
"""Draw the direct track E0's list cards (the episode is otherwise title cards only).

    python3 docs/video/tools/e0_cards.py docs/video/scripts/v3/direct/E0-how-a-lab-works.md

A scene whose screen line reads `Title card: "<title>". Three rows: "<a>: <b>". ...` gets a card with the
title and one row per quoted item, the part before ": " in bold. Output:
$HACTU8_VIDEO_OUT/direct/<script stem>/media/scene-NN.png. Other scenes keep their plain title card.
"""
from __future__ import annotations

import html
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lab_visuals as lv  # noqa: E402

ROWS = re.compile(r'Title card: "([^"]+)"\.\s*\w+ rows?:\s*(.*)', re.S)
STYLE = ("<style>.rows{margin-top:40px;font-size:42px;line-height:1.35}"
         ".row{display:flex;gap:40px;padding:30px 0;border-bottom:1px solid #30363d}"
         ".row b{flex:0 0 420px;color:#e6edf3}.row span{color:#c9d1d9}</style>")


def main() -> int:
    script = Path(sys.argv[1])
    media = Path(os.environ.get("HACTU8_VIDEO_OUT", "/Volumes/DockerDisk/hactu8-video-v3")) / "direct" / script.stem / "media"
    jobs = []
    for i, (name, scr) in enumerate(lv.scenes_of(script.read_text()), 1):
        m = ROWS.search(scr)
        if not m:
            continue
        rows = []
        for item in re.findall(r'"([^"]+)"', m.group(2)):
            head, _, rest = item.partition(": ")
            rows.append(f'<div class="row"><b>{html.escape(head)}</b><span>{html.escape(rest)}</span></div>')
        jobs.append((lv.page(f'{STYLE}<div class="kick">How a lab works</div><h1>{html.escape(m.group(1))}</h1>'
                             f'<div class="rows">{"".join(rows)}</div>', "How a lab works"),
                     media / f"scene-{i:02d}.png"))
    if jobs:
        lv.shoot(jobs)
    print(f"{len(jobs)} list card(s) drawn in {media}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
