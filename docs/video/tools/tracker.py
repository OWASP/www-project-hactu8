#!/usr/bin/env python3
"""Build the video-series tracker page from the real files.

    python3 docs/video/tools/tracker.py [--out DIR]

Reads the scripts in docs/video/scripts, the chosen pictures and recordings in each
episode's media folder, and the built audio and video under $HACTU8_VIDEO_OUT
(default ~/Movies/hactu8-video). Writes one self-contained index.html (data and
thumbnails inline) to --out (default <video out>/tracker). Nothing is ticked by hand
except docs/video/status.json: which scripts the user has reviewed, and which
episodes are published. Standard library plus ffmpeg (for thumbnails).
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import urllib.parse
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
VIDEO = HERE.parent
OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser()
STORY = ["S1", "S2", "S3", "S4", "S5", "S6", "E0"]


def stage(n: int) -> str:
    return "Basics" if n <= 18 else "Agentic" if n <= 55 else "Commerce" if n <= 59 else "Bonus"


def parse(path: Path) -> dict:
    text = path.read_text()
    title = re.search(r"^# (.*)$", text, re.M).group(1)
    header = re.search(r"^Target:.*$", text, re.M)
    scenes = []
    for block in re.split(r"\n\s*\n", text):
        b = block.strip()
        m = re.match(r"##\s+Scene\s+\d+:\s*(.*)", b)
        if m:
            scenes.append({"name": m.group(1), "parts": []})
        elif scenes and b and not b.startswith("#"):
            kind = "screen" if b.startswith("[SCREEN") else "real" if b.startswith("{{REAL") else "vo"
            if kind == "screen":
                b = b[len("[SCREEN:"):].rstrip("]").strip()
            elif kind == "real":
                b = b[len("{{REAL:"):].rstrip("}").strip()
            scenes[-1]["parts"].append([kind, " ".join(b.split())])
    words = sum(len(p[1].split()) for s in scenes for p in s["parts"] if p[0] == "vo")
    return {"title": title, "header": header.group(0)[8:] if header else "", "scenes": scenes, "words": words,
            "real_open": "{{REAL" in text}


def thumb(path: Path) -> str:
    with tempfile.NamedTemporaryFile(suffix=".jpg") as t:
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(path), "-vf", "scale=480:-2", "-q:v", "5", t.name],
                       check=True)
        return "data:image/jpeg;base64," + base64.b64encode(Path(t.name).read_bytes()).decode()


def export_name(code: str, title: str) -> str:
    import sys
    sys.path.insert(0, str(HERE))
    from build_video import export_name as en
    return en(code, title)


def questions_html() -> str:
    """docs/video/review/QUESTIONS.md as simple HTML: headings, numbered and bulleted lists, bold, code."""
    q = VIDEO / "review" / "QUESTIONS.md"
    if not q.exists():
        return ""
    import html as h
    out, lst = [], None
    for line in q.read_text().splitlines():
        t = h.escape(line.strip())
        t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
        t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
        kind = "ol" if re.match(r"\d+\. ", t) else "ul" if t.startswith("- ") else None
        if lst and kind != lst:
            out.append(f"</{lst}>")
            lst = None
        if kind:
            if not lst:
                out.append(f'<{kind} start="{t.split(".")[0]}">' if kind == "ol" else "<ul>")
                lst = kind
            out.append("<li>" + re.sub(r"^(\d+\. |- )", "", t) + "</li>")
        elif t.startswith("## "):
            out.append(f"<h2>{t[3:]}</h2>")
        elif t.startswith("# "):
            out.append(f"<h1>{t[2:]}</h1>")
        elif t:
            out.append(f"<p>{t}</p>")
    if lst:
        out.append(f"</{lst}>")
    return "\n".join(out)


def seconds(p: Path) -> float | None:
    """The built video's real running time, so the page's time left is exact."""
    if not p.exists():
        return None
    r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(p)],
                       capture_output=True, text=True)
    try:
        return round(float(r.stdout.strip()), 1)
    except ValueError:
        return None


def stamp(p: Path) -> str | None:
    return time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime(p.stat().st_mtime)) if p.exists() else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT / "tracker")
    ap.add_argument("--beside", type=Path, help="write 'HACTU8 review page.html' into this folder of exported videos "
                    "(the hand-over folder), playing the full videos beside it; no previews are made")
    a = ap.parse_args()
    status = json.loads((VIDEO / "status.json").read_text()) if (VIDEO / "status.json").exists() else {}
    reviewed, published = set(status.get("reviewed", [])), set(status.get("published", []))
    files = sorted((VIDEO / "scripts/story").glob("S*.md")) + [next((VIDEO / "scripts").glob("E0-*.md"))] \
        + sorted((VIDEO / "scripts/labs").glob("L*.md"))
    shots = (VIDEO / "art/shots.md").read_text()
    eps = []
    for f in files:
        code = f.stem.split("-")[0]
        d = parse(f)
        media = OUT / f.stem / "media"
        pics = sorted(p for p in media.glob("scene-*") if p.suffix in (".png", ".jpg")) if media.exists() else []
        clips = sorted(media.glob("scene-*.mp4")) if media.exists() else []
        n_scenes = len(d["scenes"])
        if code.startswith("S"):  # every story episode, S7 included
            block, need_pics, need_clips = "Story", len(re.findall(rf"^### {code} ", shots, re.M)), 0
        elif code == "E0":
            block, need_pics, need_clips = "Start", 1, n_scenes - 1
        else:
            block, need_pics, need_clips = stage(int(code[1:])), 1, n_scenes - 1
        h = d["header"]
        model = "echo only" if "echo only" in h else (re.search(r"--model ([\w.:]+)", h).group(1)
                                                         if re.search(r"--model ([\w.:]+)", h) else "")
        exp = OUT / "export" / (export_name(code, d["title"]) + ".mp4")
        eps.append({
            "code": code, "slug": code.lower(), "title": re.sub(r"^[A-Z]+\d+:\s*", "", d["title"]), "block": block,
            "file": f"docs/video/scripts/{f.relative_to(VIDEO / 'scripts')}",
            "header": h, "model": model, "words": d["words"], "minutes": round(d["words"] / 155, 1),
            "scenes": d["scenes"], "export": exp.name,
            "s_script": "reviewed" if code in reviewed else "draft",
            "s_pics": [len(pics), need_pics], "s_clips": [len(clips), need_clips],
            "s_real": None if block in ("Story", "Start") or model == "echo only" else (not d["real_open"]),
            # Lab runs for the recording: one echo run, plus three on the real model where there is one.
            "runs": None if block in ("Story", "Start") else [
                len(list((OUT / "runs" / code).glob("*.json"))) if (OUT / "runs" / code).exists() else 0,
                1 if model == "echo only" else 4],
            "s_voice": (OUT / f.stem / "episode.mp3").exists(), "s_video": exp.exists(),
            # When the video was last rebuilt and the script last edited (UTC), so marks made before then ask again.
            "video_at": stamp(exp), "script_at": stamp(f), "seconds": seconds(exp),
            "s_pub": code in published,
            "thumbs": [thumb(p) for p in pics[:6]],
        })
    # Watchable previews: small 360p copies (an artifact holds at most 256 MB in all) the page plays from its own files (the full exports stay local).
    vids = (a.beside / "captions") if a.beside else (a.out / "videos")
    vids.mkdir(parents=True, exist_ok=True)
    for e in eps:
        if a.beside:  # play the full video that sits next to the page; captions as WebVTT in captions/
            src, srt = a.beside / e["export"], (a.beside / e["export"]).with_suffix(".srt")
            e["preview"] = urllib.parse.quote(e["export"]) if src.exists() else None
            e["captions"] = None
            if src.exists() and srt.exists():
                vtt = vids / f"{e['slug']}.vtt"
                vtt.write_text("WEBVTT\n\n" + re.sub(r"(\d\d:\d\d:\d\d),(\d\d\d)", r"\1.\2", srt.read_text()))
                e["captions"] = f"captions/{vtt.name}"
            continue
        src = OUT / "export" / e["export"]
        e["preview"] = None
        if src.exists():
            mp4, vtt = vids / f"{e['slug']}.mp4", vids / f"{e['slug']}.vtt"
            if not mp4.exists() or mp4.stat().st_mtime < src.stat().st_mtime:
                subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(src), "-vf", "scale=-2:360",
                                "-c:v", "libx264", "-preset", "slow", "-crf", "33", "-r", "10", "-c:a", "aac", "-b:a", "40k",
                                "-ac", "1", "-movflags", "+faststart", str(mp4)], check=True)
            srt = src.with_suffix(".srt")
            if srt.exists():
                vtt.write_text("WEBVTT\n\n" + re.sub(r"(\d\d:\d\d:\d\d),(\d\d\d)", r"\1.\2", srt.read_text()))
            e["preview"] = f"videos/{mp4.name}"
            e["captions"] = f"videos/{vtt.name}" if srt.exists() else None
    # Videos on YouTube (from youtube_publish.py's state): the page plays the YouTube copy while it is
    # current, that is uploaded after the video was last built; otherwise it plays the local preview.
    yt = OUT / "export" / "youtube-state.json"
    yt = json.loads(yt.read_text()).get("videos", {}) if yt.exists() else {}
    for e in eps:
        rec = yt.get(Path(e["export"]).stem, {})
        e["youtube"] = None
        if rec.get("id"):
            up = rec.get("uploaded_at", "")[:16] + "Z" if rec.get("uploaded_at") else ""
            e["youtube"] = {"id": rec["id"], "url": rec.get("url") or f"https://youtu.be/{rec['id']}",
                            "privacy": rec.get("privacy", ""), "uploaded_at": up,
                            "current": bool(up) and (not e["video_at"] or up >= e["video_at"])}
            if rec.get("privacy") == "public":
                e["s_pub"] = True
    long_cut = OUT / "export" / (export_name("start-here", "") + ".mp4")
    data = {"built": time.strftime("%Y-%m-%d %H:%M"), "episodes": eps, "local": bool(a.beside),
            "long_cut": {"video": long_cut.exists(), "pub": "start-here" in published,
                         "name": long_cut.name}}
    page = (HERE / "tracker.html").read_text().replace("<!--QUESTIONS-->", "" if a.beside else questions_html()).replace(
        "/*DATA*/null", json.dumps(data).replace("</", "<\\/"))
    if a.beside:  # the copy for the hand-over folder: open it from a downloaded copy of that folder
        (a.beside / "HACTU8 review page.html").write_text(page)
        print(a.beside / "HACTU8 review page.html")
        return
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "index.html").write_text(page)
    sign = OUT / "art" / "sign.png"  # gallery card picture, 1200x630
    if sign.exists() and not (a.out / "thumb.jpg").exists():
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(sign), "-vf",
                        "scale=1200:630:force_original_aspect_ratio=increase,crop=1200:630", "-q:v", "4",
                        str(a.out / "thumb.jpg")], check=True)
    print(a.out / "index.html")


if __name__ == "__main__":
    main()
