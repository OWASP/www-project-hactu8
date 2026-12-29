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
    return "Basics" if n <= 18 else "Agentic" if n <= 55 else "Commerce" if n <= 59 else "Hybrid" if 61 <= n <= 76 else "Bonus"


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


# The HACTU8 labs beyond the OWASP lists, grouped by what they attack: the no fluff order, blocks and playlists.
HX_TOPICS = {
    "PI": ("Prompt injection and jailbreaks", ["HX01", "HX02", "HX06", "HX08", "HX14"]),
    "TM": ("Attacks on models and training data", ["HX07", "HX09", "HX10", "HX18", "HX19", "HX20", "HX27", "HX29", "HX31"]),
    "MCP": ("MCP servers", ["HX03", "HX04", "HX05", "HX16", "HX17"]),
    "AG": ("Agents, skills and browsers", ["HX15", "HX22", "HX23", "HX24", "HX25", "HX26", "HX28", "HX30"]),
    "PAY": ("Agent payments and scoring", ["HX11", "HX12", "HX13", "HX21"]),
}


def section_of(rid: str) -> str:
    """The no fluff section a lab belongs to: its topic for an HX lab, else its prefix. KeyError: add it to HX_TOPICS."""
    if rid.startswith("HX"):
        return {i: k for k, (_, ids) in HX_TOPICS.items() for i in ids}[rid]
    return re.match(r"[A-Z]+", rid).group(0)


def story_sections() -> list[tuple[int, str, str]]:
    """The whimsical path's sections, (first lab, code, name): one per section video, each starting with that video."""
    out = []
    for f in sorted((VIDEO / "scripts/v3/story").glob("B*.md")):
        code, name = re.match(r"# (B\d\d): (.+)", f.read_text()).groups()
        out.append((int(code[1:]), code, name))
    return out


def story_section(n: int) -> str:
    return [code for first, code, _ in story_sections() if first <= n][-1]


def story_blocks() -> list[list[str]]:
    secs = story_sections()
    end = max(int(f.name[1:3]) for f in (VIDEO / "scripts/v3/story").glob("L*.md"))
    out = [["Story", "The story", "The story"], ["Start", "How a lab works", "How a lab works"]]
    for (first, code, name), last in zip(secs, [s[0] - 1 for s in secs[1:]] + [end]):
        labs = f"Labs {first} to {last}" if last > first else f"{'Bonus lab' if first == 60 else 'Lab'} {first}"
        out.append([code, f"{labs}: {name}", f"{labs}: {name}"])
    return out + [["End", "The end of the story", "The end"]]


V3_BLOCKS = {
    "story": story_blocks(),
    "direct": [["Start", "How a lab works", "How a lab works"],
               ["LLM", "OWASP Top 10 for LLM Applications", "LLM Top 10"],
               ["ASI", "OWASP Top 10 for Agentic Applications", "Agentic Top 10"],
               ["AGX", "Agentic gateway labs (AGX)", "AGX labs"],
               *([k, name, name] for k, (name, _) in HX_TOPICS.items()),
               ["HY", "Hybrid attacks (HY)", "HY labs"]],
}


def collect(files: list[Path], out: Path, status: dict, track: str | None = None) -> list[dict]:
    """One entry per script. out: where this track's episodes, runs and exports are built."""
    reviewed, published = set(status.get("reviewed", [])), set(status.get("published", []))
    shots = (VIDEO / "art/shots.md").read_text()
    eps = []
    for f in files:
        code = f.stem.split("-")[0]
        d = parse(f)
        media = out / f.stem / "media"
        pics = sorted(p for p in media.glob("scene-*") if p.suffix in (".png", ".jpg")) if media.exists() else []
        clips = sorted(media.glob("scene-*.mp4")) if media.exists() else []
        n_scenes = len(d["scenes"])
        if code == "S7":  # the story's last part, watched after every lab
            block, need_pics, need_clips = "End", n_scenes, 0
        elif code.startswith("S"):
            block, need_pics, need_clips = "Story", len(re.findall(rf"^### {code} ", shots, re.M)), 0
        elif code == "E0":
            block, need_pics, need_clips = "Start", 1, n_scenes - 1
        elif code.startswith("B"):  # a section video: first in the section of the lab it is numbered for
            block, need_pics, need_clips = stage(int(code[1:])), n_scenes - 1, 1
        else:
            block, need_pics, need_clips = stage(int(code[1:])), 1, n_scenes - 1
        if track:  # v3 labs: every scene has its picture (cards, boards, recordings)
            need_pics, need_clips = (n_scenes, 0) if code.startswith("L") else (need_pics, need_clips)
        h = d["header"]
        model = "echo only" if "echo only" in h else (re.search(r"--model ([\w.:]+)", h).group(1)
                                                         if re.search(r"--model ([\w.:]+)", h) else "")
        exp = out / "export" / (export_name(code, d["title"]) + ".mp4")
        title = re.sub(r"^[A-Z]+\d+:\s*", "", d["title"])
        slug, shown, twin = code.lower(), code, None
        if track:
            if track == "story" and code[0] in "LB":
                block = story_section(int(code[1:]))
            twin = ("d-" + code.lower()) if track == "story" and (code.startswith(("L", "E0")) or code in SECTIONS) else None
            if code.startswith("B"):
                shown = "Section"
            if track == "direct":
                slug, twin = "d-" + code.lower(), code.lower()
                if code.startswith("L"):  # the direct path names a lab by its OWASP or HACTU8 number
                    shown, title = title.split(" ", 1)
                    block = section_of(shown)
                elif code.startswith("B"):
                    block, twin = SECTIONS[code], twin if code in ("B26", "B61") else None
        runs = OUT / "runs" / code if not track else Path("/Volumes/DockerDisk/hactu8-video-v2/runs") / code
        eps.append({
            "code": shown, "slug": slug, "twin": twin, "title": title, "block": block,
            "file": f"docs/video/scripts/{f.relative_to(VIDEO / 'scripts')}",
            "header": h, "model": model, "words": d["words"], "minutes": round(d["words"] / 155, 1),
            "scenes": d["scenes"], "export": exp.name, "export_dir": exp.parent,
            "s_script": "reviewed" if code in reviewed and not track else "draft",
            "s_pics": [len(pics) if not track or code.startswith("L") else max(len(pics), need_pics), need_pics],
            "s_clips": [len(clips), need_clips] if not track else [0, 0],
            "s_real": None if block in ("Story", "Start", "End") or code.startswith("B") or model == "echo only" else (not d["real_open"]),
            # Lab runs for the recording: one echo run, plus three on the real model where there is one.
            "runs": None if block in ("Story", "Start", "End") or code.startswith("B") else [
                len(list(runs.glob("*.json"))) if runs.exists() else 0, 1 if model == "echo only" else 4],
            "s_voice": (out / f.stem / "episode.mp3").exists(), "s_video": exp.exists(),
            # When the video was last rebuilt and the script last edited (UTC), so marks made before then ask again.
            "video_at": stamp(exp), "script_at": stamp(f), "seconds": seconds(exp),
            "s_pub": code in published and not track,
            "thumbs": [thumb(p) for p in pics[:6]],
        })
    return eps


def previews(eps: list[dict], vids: Path, beside: Path | None, sub: str = "") -> None:
    """Watchable previews: small 360p copies (an artifact holds at most 256 MB in all) the page plays from its own
    files; or, beside the full videos in the hand-over folder (sub: the track's folder there), the videos themselves."""
    vids.mkdir(parents=True, exist_ok=True)
    for e in eps:
        src_dir = Path(e.pop("export_dir"))
        if beside:  # play the full video that sits next to the page; captions as WebVTT in captions/
            src = beside / sub / e["export"]
            srt = src.with_suffix(".srt")
            e["preview"] = urllib.parse.quote(f"{sub}/{e['export']}" if sub else e["export"]) if src.exists() else None
            e["captions"] = None
            if src.exists() and srt.exists():
                vtt = vids / f"{e['slug']}.vtt"
                vtt.write_text("WEBVTT\n\n" + re.sub(r"(\d\d:\d\d:\d\d),(\d\d\d)", r"\1.\2", srt.read_text()))
                e["captions"] = f"captions/{vtt.name}"
            continue
        src = src_dir / e["export"]
        e["preview"] = None
        if src.exists():
            mp4, vtt = vids / f"{e['slug']}.mp4", vids / f"{e['slug']}.vtt"
            if not mp4.exists() or mp4.stat().st_mtime < src.stat().st_mtime:
                subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(src), "-vf", "scale=-2:360",
                                "-c:v", "libx264", "-preset", "slow", "-crf", "34", "-r", "8", "-c:a", "aac", "-b:a", "32k",
                                "-ac", "1", "-movflags", "+faststart", str(mp4)], check=True)
            srt = src.with_suffix(".srt")
            if srt.exists():
                vtt.write_text("WEBVTT\n\n" + re.sub(r"(\d\d:\d\d:\d\d),(\d\d\d)", r"\1.\2", srt.read_text()))
            e["preview"] = f"videos/{mp4.name}"
            e["captions"] = f"videos/{vtt.name}" if srt.exists() else None


def youtube(eps: list[dict], export: Path) -> None:
    """Videos on YouTube (from youtube_publish.py's state): the page plays the YouTube copy while it is
    current, that is uploaded after the video was last built; otherwise it plays the local preview."""
    yt = export / "youtube-state.json"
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


# Section videos on the direct path, and the section each one introduces. B26 and B61 are also the story's codes for the
# same labs; the B8x ones have no twin, because the story groups its labs differently.
SECTIONS = {"B26": "AGX", "B61": "HY", "B81": "LLM", "B82": "ASI", "B83": "PI", "B84": "TM", "B85": "MCP", "B86": "AG", "B87": "PAY"}
V3_FOLDERS = {"story": "Whimsical", "direct": "No fluff"}  # the hand-over folder's track folders


def v3_files(track: str) -> list[Path]:
    v3 = VIDEO / "scripts" / "v3" / track
    labs, secs = sorted(v3.glob("L*.md")), {p.name[:3]: p for p in v3.glob("B*.md")}
    if track == "story":
        return sorted((VIDEO / "scripts/story").glob("S[1-6]-*.md")) + [next((VIDEO / "scripts").glob("E0-*.md"))] \
            + sorted([*labs, *secs.values()], key=lambda p: (p.name[1:3], p.name[0])) \
            + sorted((VIDEO / "scripts/story").glob("S7-*.md"))  # B26 just before L26; S7 closes the year, after every lab
    order = {r["code"]: i for i, r in enumerate(json.loads((VIDEO / "diagrams" / "v3" / "direct-order.json").read_text()))}
    out = sorted(labs, key=lambda p: order.get(p.name[:3], 999))
    for code, prefix in SECTIONS.items():
        if code in secs:  # before the first lab of its section
            out.insert(next(i for i, p in enumerate(out) if section_of(p.name[4:].split("-")[0].upper()) == prefix), secs[code])
    return sorted(v3.glob("E0-*.md")) + out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT / "tracker")
    ap.add_argument("--beside", type=Path, help="write 'HACTU8 review page.html' into this folder of exported videos "
                    "(the hand-over folder), playing the full videos beside it; no previews are made")
    ap.add_argument("--v3", action="store_true", help="both paths, whimsical and no fluff, from scripts/v3 and "
                    "$HACTU8_VIDEO_OUT/<story|direct>; with --beside, the videos are in its Whimsical and No fluff folders")
    a = ap.parse_args()
    status = json.loads((VIDEO / "status.json").read_text()) if (VIDEO / "status.json").exists() else {}
    vids = (a.beside / "captions") if a.beside else (a.out / "videos")
    if a.v3:
        tracks = {}
        for track in ("story", "direct"):
            os.environ["HACTU8_TRACK"] = track  # export names differ by path (build_video.export_name)
            eps = collect(v3_files(track), OUT / track, status, track)
            previews(eps, vids, a.beside, V3_FOLDERS[track] if a.beside else "")
            youtube(eps, OUT / track / "export")
            tracks[track] = {"episodes": eps, "blocks": V3_BLOCKS[track]}
        data = {"built": time.strftime("%Y-%m-%d %H:%M"), "version": "v3", "local": bool(a.beside), "tracks": tracks,
                "long_cut": {"video": False, "pub": False, "name": ""}}
        for t in tracks.values():
            t.update(built=data["built"], local=data["local"], long_cut=data["long_cut"])
    else:
        files = sorted((VIDEO / "scripts/story").glob("S*.md")) + [next((VIDEO / "scripts").glob("E0-*.md"))] \
            + sorted((VIDEO / "scripts/labs").glob("L*.md"))
        eps = collect(files, OUT, status)
        previews(eps, vids, a.beside)
        youtube(eps, OUT / "export")
        long_cut = OUT / "export" / (export_name("start-here", "") + ".mp4")
        data = {"built": time.strftime("%Y-%m-%d %H:%M"), "episodes": eps, "local": bool(a.beside),
                "long_cut": {"video": long_cut.exists(), "pub": "start-here" in status.get("published", []),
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
    if not sign.exists():
        sign = Path("/Volumes/DockerDisk/hactu8-video-v2/art/sign.png")
    if sign.exists() and not (a.out / "thumb.jpg").exists():
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(sign), "-vf",
                        "scale=1200:630:force_original_aspect_ratio=increase,crop=1200:630", "-q:v", "4",
                        str(a.out / "thumb.jpg")], check=True)
    print(a.out / "index.html")


if __name__ == "__main__":
    main()
