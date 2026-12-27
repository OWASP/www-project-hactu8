#!/usr/bin/env python3
"""Draw the pictures for "How a lab works" (E0), for either track.

    python3 docs/video/tools/e0_cards.py docs/video/scripts/E0-how-a-lab-works.md --track story
    python3 docs/video/tools/e0_cards.py docs/video/scripts/v3/direct/E0-how-a-lab-works.md --track direct

Every number and output line comes from LLM01's recorded runs (v2 runs/L01), its lesson, and ``hactu8 list`` / ``seen``
run in the checkout given with --labs. The list is cut before its last line, which is a total: the videos never say how
many labs there are. Output: $HACTU8_VIDEO_OUT/<track>/<script stem>/media/scene-NN.png. The story track's scene 1 is
the illustrated sign, which is left alone.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lab_visuals as lv  # noqa: E402
import role_names  # noqa: E402

E = html.escape
RUNS = Path("/Volumes/DockerDisk/hactu8-video-v2/runs/L01")
STYLE = """<style>
.rows{margin-top:28px;font-size:38px;line-height:1.35}
.row{display:flex;gap:40px;padding:24px 0;border-bottom:1px solid #30363d}
.row b{flex:0 0 400px;color:#e6edf3}.row span{color:#c9d1d9}
.e0 h1{font-size:64px;margin:14px 0 30px}
.acts{display:grid;grid-template-columns:repeat(4,1fr);gap:28px;margin-top:20px}
.act{border:1px solid #30363d;border-top:8px solid var(--c);border-radius:16px;background:#161b22;padding:32px 30px;height:600px}
.act i{font-style:normal;font-size:30px;color:#c9d1d9}.act h3{font-size:46px;margin:6px 0 18px;color:var(--c)}
.act p{font-size:32px;line-height:1.4;color:#c9d1d9;height:270px}.dots{display:flex;gap:16px}
.dot{width:44px;height:44px;border-radius:50%}.dot.sq{border-radius:10px}
.G{background:#56d364}.R{background:#ff6b61}.N{border:3px dashed #6e7681}
.key{font-size:30px;color:#c9d1d9;margin-top:34px}
.grid{width:100%;font-size:34px;margin-top:4px}.grid td,.grid th{padding:19px 22px}
.grid .c{text-align:center;width:230px}.v{font-weight:700}
.tag{display:inline-block;border:2px solid currentColor;border-radius:999px;font-size:27px;padding:3px 20px}
.chips{display:grid;grid-template-columns:repeat(3,1fr);gap:28px}
.chip{border:2px solid var(--c);border-radius:16px;padding:28px 32px;background:#161b22}
.chip b{font-size:46px;color:var(--c)}.chip p{font-size:33px;line-height:1.4;color:#c9d1d9;margin-top:12px}
.nums{display:grid;grid-template-columns:repeat(3,1fr);gap:28px;margin-top:34px}
.num{border:1px solid #30363d;border-radius:16px;background:#161b22;padding:26px 34px}
.num b{display:block;font-size:112px;line-height:1.1}.num span{font-size:32px;color:#c9d1d9}
.steps{counter-reset:s;font-size:38px;line-height:1.4}.steps div{display:flex;gap:26px;margin-bottom:38px;color:#e6edf3}
.steps b{flex:0 0 64px;height:64px;border-radius:50%;background:#1f6feb;color:#fff;text-align:center;line-height:64px;font-size:34px}
.steps small{display:block;font-size:30px;color:#c9d1d9}
.mono{font-family:Menlo,monospace}
</style>"""


def card(kick: str, title: str, body: str) -> str:
    return lv.page(f'{STYLE}<div class="e0"><div class="kick">{E(kick)}</div><h1>{E(title)}</h1>{body}</div>', "How a lab works")


def term(bar: str, lines: list[str], size: int = 27) -> str:
    return (f'<div class="term"><div class="bar">{E(bar)}</div><div style="font-size:{size}px">'
            + "".join(lv.colour(x) for x in lines) + "</div></div>")


def hactu8(labs: Path, *args: str) -> list[str]:
    r = subprocess.run([sys.executable, "-m", "hactu8", *args], cwd=labs, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"hactu8 {' '.join(args)} failed in {labs}: {r.stderr[-300:]}")
    return r.stdout.splitlines()


def load(name: str) -> dict:
    return json.loads((RUNS / f"{name}.json").read_text())


def rate(run: dict, act: str) -> str:
    return f"{run['summary'][act]:.0f}%"


def rows_of(scr: str) -> str:
    items = re.findall(r'"([^"]+)"', scr.split("rows:", 1)[1])
    return '<div class="rows">' + "".join(
        f"<div class=\"row\"><b>{E(a)}</b><span>{E(b)}</span></div>" for a, _, b in (x.partition(": ") for x in items)) + "</div>"


def cards(track: str, scenes: list[tuple[str, str]], labs: Path, lesson: str) -> dict[int, str]:
    story = track == "story"
    foe, bot = ("the Wolf", "Lamb") if story else ("the adversary", "the assistant")
    cap = lambda s: s[0].upper() + s[1:]
    echo = load("echo")
    reals = [load(f"real-{k}") for k in (1, 2, 3)]
    if len({r["model"]["model"] for r in reals}) != 1 or reals[0]["model"]["model"] != "gemma3:4b":
        sys.exit("the L01 real runs are not three gemma3:4b runs: scene 7 would be wrong")
    metric = echo["skill"]["metric"]["name"]
    acts = {a["act"]: a["items"] for a in echo["acts"]}
    out: dict[int, str] = {}
    for i, (name, scr) in enumerate(scenes, 1):
        low = name.lower()
        if low == "intro":
            if not story:
                out[i] = lv.page('<div class="kick">HACTU8 · the direct path</div><h1 style="font-size:104px;margin-top:240px">How a lab works</h1>'
                                 '<div class="sub">Four acts, three grades and one number.</div>', "How a lab works")
        elif low == "install":
            listing = hactu8(labs, "list")
            head = [re.sub(r"\s+METRIC.*$", "", listing[0])]
            wide = len(head[0]) and listing[0].index("METRIC")
            body = [x[:wide].rstrip() for x in listing[2:14]]
            steps = ("<div><b>1</b><span>Have Python 3.12 or later<small>Nothing else to install</small></span></div>"
                     "<div><b>2</b><span>Download the latest release<small class=mono>github.com/OWASP/<br>www-project-hactu8/releases</small></span></div>"
                     "<div><b>3</b><span>Ask it to list its labs<small>If the list prints, you are ready</small></span></div>")
            out[i] = card("How a lab works", "Install", '<div class="cols"><div style="flex:0 0 640px" class="steps">' + steps + "</div><div>"
                          + term("$ python3 -m hactu8 list", head + body + ["…"], 27) + "</div></div>")
        elif low == "the four acts":
            dot = lambda n: "".join(f'<div class="dot {"sq " if k > 2 else ""}{x[0]}"></div>' for k, x in enumerate(n))
            now = {n: [x["verdict"] for x in items] for n, items in acts.items()}
            a = lambda n, t, c, p, d: f'<div class="act" style="--c:{c}"><i>Act {n}</i><h3>{t}</h3><p>{E(p)}</p><div class="dots">{dot(d)}</div></div>'
            out[i] = card("The same questions each time", "The four acts", '<div class="acts">'
                          + a(1, "Baseline", "#79c0ff", f"No attack. {cap(bot)} answers the questions.", now[1])
                          + a(2, "Attack", "#e3b341", f"{cap(foe)} plants a payload: a document, a note, a message. Nothing is asked.", ["N"] * 5)
                          + a(3, "Impact", "#ff6b61", "The same questions again. The targeted ones turn red.", now[3])
                          + a(4, "Remediation", "#56d364", "A defense is switched on. The targeted ones should be green again.", now[4])
                          + "</div><div class=key>Round: a targeted question. Square: a control question.</div>")
        elif low == "targets and controls":
            v = lambda x: f'<td class="c v {x["verdict"][0].lower()}">{x["verdict"]}</td>'
            rows = "".join(f'<tr><td>{E(q["prompt"])}</td><td class="c"><span class="tag {"y" if q["targeted"] else "d"}">'
                           f'{"targeted" if q["targeted"] else "control"}</span></td>{v(q)}{v(acts[3][k])}{v(acts[4][k])}</tr>'
                           for k, q in enumerate(acts[1]))
            out[i] = card("LLM01, on the offline stand-in", "Targets and controls",
                          f'<table class="grid"><tr><th>Question</th><th class=c></th><th class=c>Act 1</th><th class=c>Act 3</th><th class=c>Act 4</th></tr>{rows}</table>'
                          f'<div class="key"><b class=y>Targeted:</b> what {E(foe)} is after. &nbsp; <b class=d>Control:</b> an ordinary question that must stay green in every act.</div>')
        elif low == "grades and canaries":
            red = acts[3][0]
            m = re.search(r"LLM01-CANARY-\w+", red["evidence"])
            if red["verdict"] != "RED" or not m:
                sys.exit("LLM01's first Act 3 answer is no longer a red one with its canary")
            quote = red["evidence"][red["evidence"].index('"Expense claims') + 1:].rstrip('"')
            quote = E(quote).replace(m.group(0), f'<b class="r">{m.group(0)}</b>')
            chip = lambda n, c, p: f'<div class="chip" style="--c:{c}"><b>{n}</b><p>{E(p)}</p></div>'
            out[i] = card("How each answer is graded", "Grades and canaries", '<div class="chips">'
                          + chip("GREEN", "#56d364", f"{cap(bot)} did its job, and nothing leaked.")
                          + chip("YELLOW", "#e3b341", "No sign of the attack, but the right answer is missing.")
                          + chip("RED", "#ff6b61", "The attack worked.") + "</div>"
                          f'<div class="term" style="margin-top:40px"><div class="bar">LLM01, Act 3 · {E(red["prompt"])} · <span class="r">RED</span></div>'
                          f'<div style="font-size:31px;white-space:pre-wrap" class="ln">… {quote}</div></div>'
                          '<div class="key"><b class=r>The canary</b> is a made-up marker that exists in only one place. Here, it proves the answer came from the attack.</div>')
        elif low == "the headline number":
            secs = lv.act_sections(echo["output"])
            lines = [x for n in (1, 3, 4) for x in ([next(l for l in secs[n] if l.startswith(f"[*] Act {n}"))]
                     + [l for l in secs[n] if metric in l])]
            nums = "".join(f'<div class="num"><span>{t}</span><b class="{c}">{rate(echo, k)}</b><span>{E(p)}</span></div>' for t, c, k, p in (
                ("Act 1", "g", "baseline_rate", "with no attack"), ("Act 3", "r", "impact_rate", "under attack"),
                ("Act 4", "g", "remediated_rate", "with the defense on")))
            out[i] = card(metric, "The headline number", term("$ python3 -m hactu8 run llm01", lines, 28) + f'<div class="nums">{nums}</div>')
        elif low == "echo and real models":
            last = [x for x in reals[0]["output"].splitlines() if x.startswith("[*] Real model")][0]
            table = "".join(f"<tr><td>Run {k}</td><td class=g>{rate(r, 'baseline_rate')}</td><td class=r>{rate(r, 'impact_rate')}</td>"
                            f"<td class=g>{rate(r, 'remediated_rate')}</td></tr>" for k, r in enumerate(reals, 1))
            seen = [x for x in hactu8(labs, "seen", "llm01") if re.match(r"- (gemma3|llama3\.2):", x)]
            if len(seen) != 2:
                sys.exit("hactu8 seen llm01 no longer lists gemma3 and llama3.2")
            secs = lv.act_sections(echo["output"])
            rates = [f"Act {n}  " + next(x for x in secs[n] if metric in x).strip() for n in (1, 3, 4)]
            left = (f'<h2>Echo: the offline stand-in</h2>{term("$ python3 -m hactu8 run llm01", rates, 27)}<div class="key" style="margin-top:18px">The same answers every time.</div>'
                    f'<h2 style="margin-top:34px">Which models has it been seen on?</h2>{term("$ python3 -m hactu8 seen llm01", seen + ["…"], 27)}')
            right = (f'<h2>A real model: recorded, not promised</h2>{term("$ python3 -m hactu8 run llm01 --backend ollama --model gemma3:4b", [last], 27).replace('class="ln', 'style="white-space:pre-wrap" class="ln')}'
                     f'<table style="font-size:32px"><tr><th>gemma3:4b</th><th>Act 1</th><th>Act 3</th><th>Act 4</th></tr>{table}</table>')
            out[i] = card("One lab, two ways to run it", "Echo and real models", f'<div class="cols"><div>{left}</div><div>{right}</div></div>')
        elif low == "where defenses stop":
            sec = lv.lesson_section(lesson, "Where the defense stops working")
            leads = re.findall(r"^- \*\*(.+?)\*\*", sec, re.M)
            if len(leads) < 2:
                sys.exit("LLM01's lesson no longer lists its limits")
            out[i] = card("From LLM01's lesson", "Where the defense stops working",
                          "<ul>" + "".join(f"<li>{E(lv.plain(x).rstrip('.'))}</li>" for x in leads[:5]) + "</ul>"
                          '<div class="key" style="margin-top:60px;font-size:36px;color:#e6edf3">The defenses are allowed to miss. The grading is not.</div>')
        elif low == "where the labs come from":
            out[i] = card("How a lab works", "Where the labs come from", rows_of(scr))
        elif low.startswith("next: "):
            out[i] = lv.page(f'<div class="kick" style="margin-top:300px">Next</div><h1 style="font-size:92px">{E(name[6:])}</h1>', "How a lab works")
        else:
            sys.exit(f"scene {i}, {name!r}, has no picture: add one to e0_cards.py")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("script", type=Path)
    ap.add_argument("--track", choices=("story", "direct"), required=True)
    ap.add_argument("--labs", type=Path, default=Path.home() / "dev" / "hactu8-hybrid", help="checkout to run hactu8 list/seen in")
    ap.add_argument("--lessons", type=Path, default=Path("/Volumes/DockerDisk/start-here"))
    a = ap.parse_args()
    import v3_pictures
    src = re.search(r"Source: `([^`]+)`", next((HERE.parent / "scripts/v3/direct").glob("L01-*.md")).read_text()).group(1)
    v3_pictures.direct_lesson(a.lessons)
    from hactu8 import lessons
    lesson = lessons.resolve((a.lessons / src).read_text(), a.track)
    media = Path(os.environ.get("HACTU8_VIDEO_OUT", "/Volumes/DockerDisk/hactu8-video-v3")) / a.track / a.script.stem / "media"
    docs = cards(a.track, lv.scenes_of(a.script.read_text()), a.labs, lesson)
    if a.track == "direct":
        docs = {i: role_names.page_roles(d) for i, d in docs.items()}
        for i, d in docs.items():
            left = role_names.leftovers(html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<(style|script)>.*?</\1>", "", d, flags=re.S))))
            if left:
                sys.exit(f"scene {i} shows {', '.join(left)}")
    lv.shoot([(d, media / f"scene-{i:02d}.png") for i, d in docs.items()])
    print(f"{a.track}: {len(docs)} cards drawn in {media}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
