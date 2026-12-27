#!/usr/bin/env python3
"""Draw the screen for each lab scene from the lab's own results and lesson.

    python3 docs/video/tools/lab_visuals.py [--only L01,L02] [--force]

Reads $HACTU8_VIDEO_OUT/runs/<code>/echo.json (and real-1..3.json) from
record_runs.py, the lab script and the lab's LESSON.md, and writes
$HACTU8_VIDEO_OUT/<script>/media/scene-NN.png (1920x1080), drawn as HTML and
captured with headless Chrome:

    What it is                      title card
    Act one .. Act four             the act's lines from the echo run, as on the console
                                    (Act two adds the attack file the lesson links)
    Where the defense stops working the lesson's limits, one line each
    On a real model                 the three real runs side by side (once all three exist)
    Why this one stays on the stand-in   the script's card text
    Check yourself                  the lesson's first question and the next episode

Scene 1 (the opener picture) and any other scene are left alone: build_video.py
falls back to a title card. Existing pictures are kept unless --force.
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

HERE = Path(__file__).resolve().parent
VIDEO = HERE.parent
REPO = VIDEO.parent.parent
OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser()
# The run table's pill for story_holds (all four acts went as designed); v3_pictures.py sets plain words for the direct track.
HOLDS = ("story holds", "story did not hold")
# How a lesson is read: v3_pictures.py swaps in the direct track's text (story names marked in the lesson).
LESSON_TEXT = lambda path, src: path.read_text()
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_example  # noqa: E402

ACTS = {"one": 1, "two": 2, "three": 3, "four": 4}
SCENES: set[int] = set()  # --scenes: redraw only these

CSS = """
*{box-sizing:border-box;margin:0}
body{width:1920px;height:1080px;background:#0d1117;color:#e6edf3;font-family:-apple-system,"Helvetica Neue",sans-serif;
 overflow:hidden;padding:72px 96px}
.kick{font-size:30px;color:#c9d1d9;letter-spacing:.06em;text-transform:uppercase}
h1{font-size:76px;font-weight:700;margin:18px 0 26px;line-height:1.1}
h2{font-size:44px;font-weight:600;margin:10px 0 30px;color:#e6edf3}
.sub{font-size:38px;color:#c9d1d9;line-height:1.4;max-width:1600px}
.term{background:#010409;border:1px solid #30363d;border-radius:14px;padding:28px 36px;overflow:hidden}
.bar{font-family:Menlo,monospace;font-size:24px;color:#c9d1d9;margin-bottom:18px}
.ln{font-family:Menlo,monospace;white-space:pre;overflow:hidden;text-overflow:ellipsis;line-height:1.45}
.g{color:#56d364}.r{color:#ff6b61}.y{color:#e3b341}.d{color:#79c0ff}.m{color:#c9d1d9}.h{color:#e6edf3;font-weight:700}
.cols{display:flex;gap:36px}.cols>div{flex:1;min-width:0}
ul{font-size:36px;line-height:1.45;padding-left:40px;color:#c9d1d9}li{margin-bottom:22px}
table{border-collapse:collapse;font-size:38px;width:100%;margin-top:20px}
th,td{padding:18px 26px;border-bottom:1px solid #30363d;text-align:left}th{color:#c9d1d9;font-weight:500;font-size:30px}
.pill{display:inline-block;padding:4px 18px;border-radius:999px;font-size:28px;border:1px solid currentColor}
.foot{position:absolute;left:96px;right:96px;bottom:56px;font-size:30px;color:#c9d1d9;display:flex;justify-content:space-between}
""" + (VIDEO / "diagrams" / "kit.css").read_text()


# A panel that is too tall gets smaller text, then loses whole lines from the end: never half a line.
FIT = """<script>
for (const t of document.querySelectorAll('.term')) {
  const b = t.lastElementChild; let s = parseFloat(b.style.fontSize), cut = 0;
  const tall = () => t.scrollHeight > t.clientHeight + 1 || t.getBoundingClientRect().bottom > 965;
  while (tall() && s > 20) b.style.fontSize = (s -= 1) + 'px';
  while (tall() && b.children.length > 2) { b.lastElementChild.remove(); if (cut++) b.lastElementChild.remove();
    b.insertAdjacentHTML('beforeend', '<div class="ln">…</div>'); }
}</script>"""


def page(body: str, foot: str = "") -> str:
    f = f'<div class="foot"><span>HACTU8 · OWASP</span><span>{html.escape(foot)}</span></div>' if foot else ""
    return f"<!DOCTYPE html><meta charset=utf-8><style>{CSS}</style><body>{body}{f}{FIT if 'class="term"' in body else ""}</body>"


def shoot(docs: list[tuple[str, Path]]) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        for i, (doc, dest) in enumerate(docs):
            src = Path(tmp) / f"{i}.html"
            src.write_text(doc)
            dest.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
                            f"--screenshot={dest}", "--window-size=1920,1080", f"file://{src}"],
                           capture_output=True, timeout=60)


def colour(line: str) -> str:
    c = ("g" if "-> GREEN" in line else "r" if "RED" in line or "canary" in line.lower() or "@assistant" in line else "y" if "YELLOW" in line else "g" if "GREEN" in line else
         "d" if line.startswith("[defense]") else "m" if line.strip().startswith("held_by") else
         "h" if re.match(r"\[\*\] Act", line) else "")
    return f'<div class="ln {c}">{html.escape(line) or "&nbsp;"}</div>'


def term(lines: list[str], bar: str, height: int) -> str:
    n = max(len(lines), 8)
    size = max(22, min(30, int((height - 80) / (n * 1.5))))
    wrap = len(lines) <= 14  # few lines: larger text, wrapped instead of cut off
    if wrap:
        size = 30
    body = "".join(colour(x) for x in lines)
    if wrap:
        body = body.replace('class="ln', 'style="white-space:pre-wrap;overflow-wrap:anywhere" class="ln')
    return f'<div class="term" style="max-height:{height}px"><div class="bar">{html.escape(bar)}</div>' \
           f'<div style="font-size:{size}px">{body}</div></div>'


def condense(lines: list[str], limit: int = 26) -> list[str]:
    """Keep a long act readable: drop held_by detail, then fold long runs of [defense] checks."""
    if len(lines) <= limit:
        return lines
    lines = [x for x in lines if not x.strip().startswith("held_by")]
    if len(lines) <= limit:
        return lines
    out, run = [], []
    for x in lines + [""]:
        if x.startswith("[defense]") and "Act " not in x:
            run.append(x)
            continue
        if run:
            out += run[:5] + ([f"[defense] … and {len(run) - 6} more checks", run[-1]] if len(run) > 6 else run[5:])
            run = []
        out.append(x)
    return out[:-1]


def act_sections(output: str) -> dict[int, list[str]]:
    secs: dict[int, list[str]] = {}
    cur = None
    for line in output.splitlines():
        m = re.match(r"\[(?:\*|defense)\] Act (\d)", line)
        if m:
            cur = int(m.group(1))
        if cur and line.startswith("[+] Reset"):
            cur = None
        if cur:
            secs.setdefault(cur, []).append(line.rstrip())
    for k in secs:
        while secs[k] and not secs[k][-1].strip():
            secs[k].pop()
    return secs


def lesson_section(text: str, name: str) -> str:
    m = re.search(rf"^## {re.escape(name)}\s*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return m.group(1).strip() if m else ""


def plain(s: str) -> str:
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    return re.sub(r"[*`]", "", s).strip()


def first_sentence(s: str, limit: int = 220) -> str:
    s = plain(s.split("\n\n")[0])
    m = re.match(r"(.+?[.!?])(\s|$)", s)
    s = m.group(1) if m else s
    if len(s) <= limit:
        return s
    head = s[:limit]
    cut = max(head.rfind(":"), head.rfind(";"))  # before a list, first
    if cut <= limit // 4:
        cut = max(head.rfind(" ("), head.rfind(" — "))
    if cut > limit // 4:  # end the sentence before its list or aside, rather than mid-phrase
        return head[:cut].rstrip(" ,") + "."
    return head.rsplit(" ", 1)[0] + "…"


def scenes_of(text: str) -> list[tuple[str, str]]:
    out = []
    for block in re.split(r"^## Scene \d+:\s*", text, flags=re.M)[1:]:
        name = block.splitlines()[0].strip()
        scr = " ".join(re.findall(r"\[SCREEN:\s*(.*?)\]\s*$", block, re.M | re.S))
        out.append((name, scr))
    return out


def lab(f: Path, force: bool) -> int:
    code, lab_id = f.stem.split("-")[:2]
    runs = OUT / "runs" / code
    if not (runs / "echo.json").exists():
        return 0
    echo = json.loads((runs / "echo.json").read_text())
    text = f.read_text()
    src = re.search(r"Source: `([^`]+)`", text).group(1)
    lesson_path = REPO / src
    if not lesson_path.exists():
        # A lab not merged yet is recorded from its own worktree (L60, HX31: branch hx31-learning).
        trees = subprocess.run(["git", "-C", str(REPO), "worktree", "list", "--porcelain"], capture_output=True,
                               text=True).stdout
        for t in re.findall(r"^worktree (.+)$", trees, re.M):
            if (Path(t) / src).exists():
                lesson_path = Path(t) / src
                break
    lesson = LESSON_TEXT(lesson_path, src)
    title = re.search(r"^# (.+)$", text, re.M).group(1)
    risk = echo["skill"].get("risk", "")
    owasp = echo["skill"].get("owasp", "")
    media = OUT / f.stem / "media"
    secs = act_sections(echo["output"])
    act_titles = {a["act"]: a.get("title", "") for a in echo["acts"]}
    foot = f"{code} · {title.split(':', 1)[-1].strip()}"
    docs = []
    for i, (name, scr) in enumerate(scenes_of(text), 1):
        dest = media / f"scene-{i:02d}.png"
        # Scene 1 is the opener picture, except on the direct track, where one card both opens the episode and
        # says what the risk is: its screen line names a Subtitle (the v2 "Introduction" and "What it is" merged).
        opener = i == 1 and 'Subtitle: "' in scr
        if (i == 1 and not opener) or (dest.exists() and not force) or (SCENES and i not in SCENES):
            continue
        quotes = re.findall(r'"([^"]+)"', scr)
        low = name.lower()
        doc = None
        if opener:
            head = quotes[0] if quotes else f"{owasp}: {risk}"
            big, _, small = head.partition(". ")
            what = first_sentence(lesson_section(lesson, "What it is"), 260)
            sub = re.search(r'Subtitle: "([^"]+)"', scr).group(1)
            if not small:  # HACTU8's own labs: say what they are, not the code again
                small = "HACTU8 lab · beyond the OWASP lists" if re.match(r"(HX|HY|AGX)\d", big) else owasp
            doc = page(f'<div class="kick">{html.escape(small)}</div><h1>{html.escape(big)}</h1>'
                       f'<div class="sub">{html.escape(what)}</div>'
                       f'<div class="sub" style="margin-top:28px;opacity:.75">{html.escape(code)} · {html.escape(sub)}'
                       f' · attack, then defense</div>', foot)
        elif low.startswith("what it is"):
            head = quotes[0] if quotes else f"{owasp}: {risk}"
            big, _, small = head.partition(". ")
            what = first_sentence(lesson_section(lesson, "What it is"), 260)
            dia = VIDEO / "diagrams" / f"{code}.html"
            if dia.exists():
                doc = page(f'<div class="kick">{html.escape(small or owasp)}</div><h1 class="sm">{html.escape(big)}</h1>'
                           f'<div class="sub sm">{html.escape(what)}</div><div class="dia">{dia.read_text()}</div>', foot)
            else:
                doc = page(f'<div class="kick">{html.escape(small or owasp)}</div><h1>{html.escape(big)}</h1>'
                           f'<div class="sub">{html.escape(what)}</div>', foot)
        elif low.startswith("act "):
            n = ACTS.get(low.split()[1].rstrip(","), 0)
            lines = condense(secs.get(n, []))
            bar = f"$ python3 -m hactu8 run {echo['skill']['id']}   ·   echo, the offline stand-in"
            if n == 2:
                bullet = re.search(r"\*\*Act 2[^\n]*", lesson)
                asset = re.search(r"\]\((assets/[^)]+)\)", bullet.group(0)) if bullet else None
                apath = lesson_path.parent / asset.group(1) if asset else None
                left = term(lines, bar, 760)
                if apath and apath.exists() and apath.suffix in (".md", ".txt", ".json", ".yaml", ".yml", ".html", ".csv", ".py", ""):
                    alines = [x[:400] for x in apath.read_text(errors="replace").splitlines()][:28]
                    right = term(alines, apath.name, 760)
                    body = f'<h2>{html.escape(act_titles.get(2, "Act 2"))}</h2><div class="cols"><div>{left}</div><div>{right}</div></div>'
                else:
                    body = f'<h2>{html.escape(act_titles.get(2, "Act 2"))}</h2>{left}'
            else:
                body = f'<h2>{html.escape(act_titles.get(n, f"Act {n}"))}</h2>' + term(lines, bar, 760)
            doc = page(body, foot)
        elif low.startswith("where the defense stops working"):
            sec = lesson_section(lesson, "Where the defense stops working")
            leads = re.findall(r"^- \*\*(.+?)\*\*", sec, re.M) or [first_sentence(b, 160) for b in re.findall(r"^- (.+)$", sec, re.M)]
            items = "".join(f"<li>{html.escape(plain(x).rstrip('.'))}</li>" for x in leads[:6])
            doc = page(f'<div class="kick">From the lesson</div><h1>Where the defense stops working</h1><ul>{items}</ul>', foot)
        elif low.startswith("on a real model"):
            reals = sorted(runs.glob("real-*.json"))
            if len(reals) < 3:
                continue
            rows, model = "", ""
            for k, r in enumerate(reals, 1):
                d = json.loads(r.read_text())
                s, model = d["summary"], d["model"]["model"]
                pct = lambda v: "–" if v is None else f"{v:.0f}%"
                hold = f'<span class="pill g">{HOLDS[0]}</span>' if s.get("story_holds") else f'<span class="pill y">{HOLDS[1]}</span>'
                rows += (f"<tr><td>Run {k}</td><td>{pct(s.get('baseline_rate'))}</td><td class=r>{pct(s.get('impact_rate'))}</td>"
                         f"<td class=g>{pct(s.get('remediated_rate'))}</td><td>{hold}</td></tr>")
            metric = echo["skill"].get("metric", {}).get("name", "attack rate")
            ex = real_example.pick(code)
            card = ""
            if ex:  # one real RED answer, as the lab recorded it (real_example.py)
                k, q, ev = ex
                body = "".join(f'<div class="ln">{real_example.CANARY.sub(lambda m: "<span class=r>" + m.group(0) + "</span>", html.escape(x))}</div>'
                               for x in real_example.card_lines(ev))
                card = (f'<div class="term" style="margin-top:26px;padding:20px 30px"><div class="bar">Run {k}, Act 3 · '
                        f'<span class="r">RED</span> · {html.escape(real_example._short(q, 70))} · what the run recorded</div>'
                        f'<div style="font-size:25px">{body}</div></div>')
            tight = ' style="font-size:30px;margin-top:6px"' if card else ''
            doc = page(f'<div class="kick">On a real model · {html.escape(model)} on Ollama, on this machine</div>'
                       f'<h1{" style=&quot;font-size:58px;margin:12px 0 14px&quot;".replace("&quot;", chr(34)) if card else ""}>Three runs, reported not asserted</h1>'
                       f'<div class="bar" style="font-size:{26 if card else 30}px">$ python3 -m hactu8 run {echo["skill"]["id"]} --backend ollama --model {html.escape(model)}</div>'
                       f'<table{tight}><tr><th></th><th>Act 1 baseline</th><th>Act 3 attack</th><th>Act 4 defended</th><th></th></tr>{rows}</table>'
                       + (card or f'<div class="sub" style="margin-top:30px;font-size:30px;color:#c9d1d9">{html.escape(metric)}, targeted questions</div>'), foot)
        elif low.startswith("why this one stays on the stand-in"):
            # The narrator's first paragraph: its first sentence is the headline, the rest the line under it.
            block = re.split(r"^## Scene \d+:\s*", text, flags=re.M)[i]
            paras = [x.strip() for x in block.split("\n\n")[1:] if x.strip() and not x.strip().startswith("[")]
            msg = paras[0] if paras else (quotes[0] if quotes else "This episode stays on the stand-in model.")
            big, _, small = msg.partition(". ")
            big = big.rstrip(".")
            sid = echo["skill"]["id"]
            # Draw the try-it commands only where the narration offers them ("the command on screen").
            spoken = " ".join(paras)
            offers = "on screen" in spoken and "model" in spoken
            cmds = (f'<div class="term" style="position:absolute;left:96px;right:96px;bottom:130px;padding:22px 30px">'
                    f'<div class="bar" style="margin:0 0 10px">Try it on your own model (any model; local or cloud)</div>'
                    f'<div style="font-family:Menlo,monospace;font-size:30px;line-height:1.6">'
                    f'<div class="ln">$ python3 -m hactu8 seen {sid}</div>'
                    f'<div class="ln h">$ python3 -m hactu8 run {sid} --backend ollama --model &lt;your model&gt;</div>'
                    f'</div></div>') if offers else ""
            hsize = ' style="font-size:60px;line-height:1.2"' if len(big) > 60 else ""
            doc = page(f'<div class="kick">Why this lab stays on the stand-in</div><h1{hsize}>{html.escape(big)}.</h1>'
                       f'<div class="sub">{html.escape(small)}</div>{cmds}', foot)
        elif low.startswith("check yourself"):
            # The card shows the question the narrator asks (the script's "A question..." paragraph),
            # falling back to the lesson's first question; then how to run the lab yourself.
            block = re.split(r"^## Scene \d+:\s*", text, flags=re.M)[i]
            asked = re.search(r"^A question[^.?]*[.:]\s*(.+?)$", block, re.M)
            q = re.search(r"^1\.\s+(.*?)(?=\n\s*\n\s*Answer:)", lesson_section(lesson, "Check yourself"), re.M | re.S)
            question = asked.group(1).strip() if asked else (plain(q.group(1)) if q else "Pause the video and answer before the next card.")
            size = 56 if len(question) < 150 else 46
            nxt = next((x for x in quotes if x.startswith("Next")), "")
            doc = page(f'<div class="kick">Check yourself</div><h1 style="font-size:{size}px;line-height:1.3">'
                       f'{html.escape(question)}</h1>'
                       f'<div class="sub" style="margin-top:40px;color:#c9d1d9">{html.escape(nxt)}</div>'
                       f'<div class="term" style="position:absolute;left:96px;right:96px;bottom:130px;padding:18px 30px">'
                       f'<div class="bar" style="margin:0">Run it yourself:  <span class="h">python3 -m hactu8 run {echo["skill"]["id"]}</span>'
                       f'   ·   the lesson is linked below the video</div></div>', foot)
        if doc:
            docs.append((doc, dest))
    shoot(docs)
    return len(docs)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--scenes", help="redraw only these scene numbers, e.g. 2,8 (with --force)")
    a = ap.parse_args()
    SCENES.update(int(x) for x in a.scenes.split(",")) if a.scenes else None
    only = set(a.only.split(",")) if a.only else None
    total = 0
    for f in sorted((VIDEO / "scripts/labs").glob("L*.md")):
        code = f.stem.split("-")[0]
        if only and code not in only:
            continue
        n = lab(f, a.force)
        total += n
        if n:
            print(f"{code}: {n} pictures", flush=True)
    print(f"{total} pictures drawn")


if __name__ == "__main__":
    sys.exit(main())
