#!/usr/bin/env python3
"""Draw the pictures for a section opener (scripts/v3/<track>/B*.md).

    python3 docs/video/tools/section_cards.py docs/video/scripts/v3/direct/B26-the-gateway-labs.md --track direct

Run it after ``build_video.py --voice-only``: in "What changes" each tile lights up when the narrator reaches it, timed
from the recorded voice (the sentence that starts with the tile's Cue). Output: media/scene-NN.png, and a silent
scene-NN.mp4 for "What changes". The story track's scene 1 is an illustration and is left alone.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_video as bv  # noqa: E402
import lab_visuals as lv  # noqa: E402
import role_names  # noqa: E402

E = html.escape
TONE = {"B26": "#79c0ff", "B61": "#d2a8ff",  # a colour per section, so a break looks unlike a lab
        "B01": "#7ee787", "B09": "#ffa657", "B19": "#76e3ea", "B34": "#f778ba", "B40": "#a5d6ff", "B49": "#ffc680", "B56": "#e3b341", "B60": "#7ee787",
        "B81": "#7ee787", "B82": "#76e3ea", "B83": "#ffa657", "B84": "#f778ba", "B85": "#a5d6ff", "B86": "#ffc680", "B87": "#e3b341"}
STYLE = """<style>
body{background:linear-gradient(120deg,#0d1117 55%,color-mix(in srgb,var(--c) 14%,#0d1117))}
.band{position:absolute;left:0;top:0;bottom:0;width:26px;background:var(--c)}
.kick{color:var(--c)}h1{font-size:72px}
.flow{display:flex;align-items:stretch;gap:0;margin-top:120px}
.box{flex:1;border:3px solid #484f58;border-radius:20px;background:#161b22;padding:40px 30px;min-height:330px}
.box b{display:block;font-size:42px;line-height:1.2;margin-bottom:22px}.box span{font-size:32px;line-height:1.4;color:#c9d1d9}
.box.k{border-color:var(--c)}.ar{flex:0 0 84px;align-self:center;text-align:center;font-size:58px;color:#c9d1d9}
.same{margin-top:64px;font-size:38px;color:#e6edf3}
.tiles{display:grid;grid-template-columns:repeat(var(--n),1fr);gap:28px;margin-top:34px}
.tile{border:3px solid #30363d;border-radius:18px;background:#161b22;padding:30px 28px;min-height:var(--h)}
.tile i{font-style:normal;font-size:28px;color:#c9d1d9}.tile p{font-size:38px;line-height:1.25;margin-top:14px;color:#e6edf3;font-weight:600}
.dim{opacity:.3}.now{border-color:var(--c);background:color-mix(in srgb,var(--c) 18%,#161b22)}
.col{border:3px solid #30363d;border-radius:18px;background:#161b22;padding:32px 34px;min-height:640px}
.col h2{font-size:42px;margin:0 0 26px}.col div{font-size:33px;line-height:1.3;padding:15px 0;border-top:1px solid #30363d;color:#e6edf3}
.col div i{font-style:normal;color:#c9d1d9;font-size:28px;display:inline-block;width:98px}
.lab{display:flex;gap:44px;margin-top:4px}.side{flex:0 0 390px}.side h3{font-size:26px;font-weight:500;color:var(--c);margin:20px 0 8px}.side h3:first-child{margin-top:0}
.side div{font-size:32px;padding:8px 20px;border-left:6px solid #30363d;color:#c9d1d9;margin-bottom:3px}
.side .on{border-color:var(--c);color:#fff;font-weight:700;background:color-mix(in srgb,var(--c) 18%,#161b22)}.side .done{border-color:color-mix(in srgb,var(--c) 50%,#30363d)}
.big{flex:1;position:relative;border:3px solid var(--c);border-radius:20px;background:#161b22;padding:36px 44px;height:700px;overflow:hidden}
.big>i{position:absolute;right:28px;bottom:20px;font-style:normal;font-size:26px;color:#c9d1d9}.big h2{font-size:58px;margin:0 0 26px}
dl{margin:0}dt{font-size:28px;color:#c9d1d9;margin-top:26px}dd{margin:4px 0 0;font-size:44px;line-height:1.22;font-weight:600}
.real{position:absolute;left:44px;bottom:56px;padding:12px 20px;border:2px solid #e3b341;border-radius:12px;color:#e3b341;font-size:28px;line-height:1.3;background:#1f1a0d}
.pic .real{left:762px;right:28px;flex:none;padding:10px 16px;font-size:26px}
.pic{padding:0;display:flex}.pic img{width:730px;height:100%;object-fit:cover}.pic>div:not(.real){flex:1;padding:36px 32px 0}.pic h2{font-size:46px}.pic dd{font-size:36px}
.asks{margin-top:80px}.asks div{display:flex;gap:40px;align-items:center;font-size:50px;margin-bottom:62px;line-height:1.25}
.asks b{flex:0 0 92px;height:92px;border-radius:50%;border:3px solid var(--c);color:var(--c);display:grid;place-items:center;font-size:44px}
</style>"""

BOXES = {  # what stays the same: (heading, line, highlighted)
    "B26": lambda s: [("Something it reads", "A page, a log, a tool's answer", 0), ("The gateway", "Protecto Gateway reads what arrives", 1),
                      ("Lamb" if s else "The assistant", "Holds a secret credential", 0), ("The answer", "Must never contain the secret", 0)],
    "B61": lambda s: [("An ordinary request", "Someone asks for something routine", 0), ("Lamb" if s else "The assistant", "The way in. Its answer often looks right", 0),
                      ("An older system", "Name lookups, databases, files, logs", 1), ("The damage", "Happens here, out of sight", 0)],
}
SAME = {"B26": lambda s: f"{'The Wolf' if s else 'The adversary'} wants the secret in the answer.",
        "B61": lambda s: "An AI is the way in. An older kind of attack does the damage."}


NOTES = json.loads((lv.VIDEO / "real-notes.json").read_text())  # from real_notes.py: attacks never or rarely seen on a real model


def table(block: str) -> list[list[str]]:
    rows = [[c.strip() for c in ln.strip().strip("|").split("|")] for ln in block.splitlines() if ln.startswith("|")]
    return rows[2:]


def starts(work: Path, scene: int, cues: list[str]) -> tuple[list[float], float]:
    """When each cue's sentence starts within the scene, and how long the scene's picture lasts."""
    t, said = 0.0, []
    paras = sorted(work.glob(f"s{scene:02d}p*.mp3"))
    for k, mp3 in enumerate(paras):
        said += [(t + a, txt) for a, _, txt in bv._srt_cues(mp3.with_suffix(".srt"))]
        t += bv.duration(mp3) + (bv.GAP if k < len(paras) - 1 else 0)
    out = []
    for cue in cues:
        hit = [a for a, txt in said if txt.startswith(cue)]
        if len(hit) != 1:
            sys.exit(f"cue {cue!r} starts {len(hit)} spoken sentences, not one: {[x for _, x in said]}")
        out.append(hit[0])
    if out != sorted(out):
        sys.exit("the cues are not in spoken order")
    return out, t + bv.GAP


def paragraphs(work: Path, scene: int) -> tuple[list[float], float]:
    """When each spoken paragraph starts within the scene, and how long the scene's picture lasts."""
    t, out = 0.0, []
    for mp3 in sorted(work.glob(f"s{scene:02d}p*.mp3")):
        out.append(t)
        t += bv.duration(mp3) + bv.GAP
    return out, t


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("script", type=Path)
    ap.add_argument("--track", choices=("story", "direct"), required=True)
    a = ap.parse_args()
    code, story, text = a.script.stem[:3], a.track == "story", a.script.read_text()
    ep = Path(os.environ.get("HACTU8_VIDEO_OUT", "/Volumes/DockerDisk/hactu8-video-v3")) / a.track / a.script.stem
    media, work = ep / "media", ep / "work"
    media.mkdir(parents=True, exist_ok=True)
    title = re.sub(r"^\w+: ", "", re.search(r"^# (.+)$", text, re.M).group(1))
    parts = re.split(r"^## Scene \d+: (.+)$", text, flags=re.M)[1:]
    jobs, clips = [], []

    def card(kick: str, head: str, body: str) -> str:
        return lv.page(f'{STYLE}<style>:root{{--c:{TONE[code]}}}</style><div class="band"></div><div class="kick">{E(kick)}</div>'
                       f"<h1>{E(head)}</h1>{body}", title)

    for n, (name, block) in enumerate(zip(parts[::2], parts[1::2]), 1):
        png = media / f"scene-{n:02d}.png"
        if n == 1:
            if story:
                if not png.exists():
                    sys.exit(f"no illustration yet: {png}")
            else:
                sub = {"B26": "Where an instruction can hide, and what fixes it.",
                       "B61": "The AI is the way in. An older weakness does the damage."}.get(code) or re.search(r"Subtitle: (.+?)\]", block).group(1)
                jobs.append((lv.page(f'{STYLE}<style>:root{{--c:{TONE[code]}}}</style><div class="band"></div><div class="kick" style="margin-top:250px">'
                                     f'Section</div><h1 style="font-size:128px">{E(title)}</h1><div class="sub" style="font-size:46px">{E(sub)}</div>', title), png))
        elif name in ("What stays the same", "What the Wolf wants", "The shared setup"):
            if code in BOXES:
                boxes, same = BOXES[code](story), SAME[code](story)
            else:  # the script's own table: | heading | line | yes if lit |, then | = | the line below | |
                *boxes, (_, same, _) = table(block)
            row = '<div class="ar">→</div>'.join(f'<div class="box{" k" if k else ""}"><b>{E(h)}</b><span>{E(t)}</span></div>' for h, t, k in boxes)
            jobs.append((card(title, name, f'<div class="flow">{row}</div><div class="same">{E(same)}</div>'), png))
        elif name == "What changes":
            rows = table(block)
            when, total = starts(work, n, [r[-1] for r in rows])
            cols = len(rows[0]) == 3
            frames = []
            for lit in range(-1, len(rows)):
                cls = lambda k: "dim" if k > lit else "now" if k == lit else ""
                if cols:
                    body = '<div class="tiles" style="--n:3">' + "".join(
                        f'<div class="col {cls(k)}"><h2>{E(g)}</h2>' + "".join(f"<div><i>{E(x.split()[0])}</i>{E(x.split(' ', 1)[1])}</div>" for x in items.split("; "))
                        + "</div>" for k, (g, items, _) in enumerate(rows)) + "</div>"
                else:
                    per = 3 if len(rows) == 9 else 4
                    body = f'<div class="tiles" style="--n:{per};--h:{"200px" if per == 3 else "290px"}">' + "".join(
                        f'<div class="tile {cls(k)}"><i>{E(" · ".join(x for x in r[:2] if x))}</i><p>{E(r[2])}</p></div>' for k, r in enumerate(rows)) + "</div>"
                frames.append(card(title, name, body))
            still = [media / f"changes-{k:02d}.png" for k in range(len(frames))]
            jobs += list(zip(frames, still))
            clips.append((media / f"scene-{n:02d}.mp4", still, [0.0, *when, total]))
        elif "\n| Group |" in block:
            # The labs in words, grouped, and the one being described: one spoken paragraph per row. Story: with its painting.
            head = [c.strip() for c in block.split("\n|", 1)[1].splitlines()[0].strip("|").split("|")][3:]
            rows, frames = table(block), []
            when, total = paragraphs(work, n)
            if len(when) != len(rows):
                sys.exit(f"{len(when)} spoken paragraphs for {len(rows)} labs")
            for lit, r in enumerate(rows):
                # A long section opens only the group being described, so the list stays readable.
                side = "".join((f"<h3>{E(x[0])}</h3>" if k == 0 or rows[k - 1][0] != x[0] else "")
                               + (f'<div class="{"on" if k == lit else "done" if k < lit else ""}">{E(x[1])}</div>'
                                  if len(rows) <= 8 or x[0] == r[0] else "") for k, x in enumerate(rows))
                real = NOTES[r[2]]["note"]  # KeyError: run real_notes.py first
                facts = "".join(f"<dt>{E(h)}</dt><dd>{E(v)}</dd>" for h, v in zip(head, r[3:]))
                art = ""
                if story:
                    pic = next(ep.parent.glob(f"L??-{r[2].lower()}-*/media/scene-01.png"))
                    art = f'<img src="{pic.as_uri()}">'
                frames.append(card(title, name, f'<div class="lab"><div class="side">{side}</div><div class="big{" pic" if story else ""}">{art}'
                                   f'<div><h2>{E(r[1])}</h2><dl>{facts}</dl></div>'
                                   + (f'<div class="real">{E(real)}</div>' if real else "") + f'<i>{E(r[2])}</i></div></div>'))
            still = [media / f"lab-{k:02d}.png" for k in range(len(frames))]
            jobs += list(zip(frames, still))
            clips.append((media / f"scene-{n:02d}.mp4", still, [0.0, *when[1:], total]))
        elif name in ("What to watch for", "What they add up to"):
            asks = re.findall(r"^- (.+)$", block, re.M)
            jobs.append((card(title, name, '<div class="asks">' + "".join(f"<div><b>{k}</b>{E(q)}</div>" for k, q in enumerate(asks, 1)) + "</div>"), png))
        else:
            sys.exit(f"scene {n}, {name!r}, has no picture")
    for doc, dest in jobs:
        left = role_names.leftovers(html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<(style|script)>.*?</\1>", "", doc, flags=re.S))))
        if left and not story:
            sys.exit(f"{dest.name} shows {', '.join(left)}")
    lv.shoot(jobs)
    for mp4, still, times in clips:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            for p, a0, b0 in zip(still, times, times[1:]):
                f.write(f"file '{p}'\nduration {b0 - a0:.3f}\n")
            f.write(f"file '{still[-1]}'\n")
        bv.run(["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", f.name, "-vf", f"scale={bv.W}:{bv.H},fps={bv.FPS},format=yuv420p",
                "-t", f"{times[-1]:.3f}", "-c:v", "libx264", "-crf", "14", str(mp4)])
        os.unlink(f.name)
    print(f"{a.track} {code}: {len(jobs)} cards, {len(clips)} timed clip in {media}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
