#!/usr/bin/env python3
"""Write the YouTube upload sheet for every built episode.

    python3 docs/video/tools/handoff.py

For each video in $HACTU8_VIDEO_OUT/export (default ~/Movies/hactu8-video/export) it
writes "<video name>.youtube.txt" beside it: title, playlist, description with
chapters (from the built scene lengths), tags and the credits line. It also writes
upload-list.csv with one row per video, in upload order. The export folder is then
everything the channel owner needs: video, captions (.srt), thumbnail (.jpg) and sheet.

    python3 docs/video/tools/handoff.py --track story|direct      # v3: one path, from scripts/v3/<track>

v3 builds into $HACTU8_VIDEO_OUT/<track>; the direct path ("no fluff") has its own titles, playlists and file names.
"""
from __future__ import annotations

import csv
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from build_video import GAP, captionable, export_name, parse, speakable  # noqa: E402

VIDEO = HERE.parent
OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser()
REPO_URL = "https://github.com/OWASP/www-project-hactu8"
BRANCH = "phase1-mvp"  # lesson links only: set to the release tag before upload (videos never name a branch)
STORY = ["S1", "S2", "S3", "S4", "S5", "S6", "E0"]
CREDITS = ("Narration: synthetic voice (Microsoft Andrew neural voice). Illustrations: AI-generated, "
           "in the style of a classic English farmyard tale. Big Field Jumpers Co., its people and its "
           "customers are fictional.")
ABOUT = ("HACTU8 is an open OWASP project: a way to assess the risks and capabilities of the AI models you "
         "use, labs where you attack a model and then defend it yourself, and an extensible harness for "
         "tests nobody has thought of yet. Build them, and share them.")

# Where each lab comes from (user, 2026-12-26: say clearly which labs are OWASP Top 10 entries and which are not).
LABS_ABOUT = ("About these labs: LLM01 to LLM10 are the OWASP Top 10 for LLM Applications (2026), and ASI01 to "
              "ASI10 are the OWASP Top 10 for Agentic Applications (2026). The HX, AGX and HY labs come from HACTU8's "
              "own research into AI attacks and defenses; they are not OWASP Top 10 entries.")
LAB_SOURCE = {"LLM": "is an entry in the OWASP Top 10 for LLM Applications (2026)",
              "ASI": "is an entry in the OWASP Top 10 for Agentic Applications (2026)",
              "HX": "is one of HACTU8's own labs, from its research into AI attacks and defenses",
              "AGX": "is one of HACTU8's own labs, from its research into AI attacks and defenses",
              "HY": "is one of HACTU8's own hybrid labs: the AI is the way in, and an older technique does the damage"}


def labs_about(lab_id: str) -> str:
    prefix = re.match(r"[A-Z]+", lab_id or "")
    own = LAB_SOURCE.get(prefix.group(0)) if prefix else None
    return f"{LABS_ABOUT} This lab, {lab_id}, {own}." if own else LABS_ABOUT


def dur(p: Path) -> float:
    return float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0",
                                 str(p)], capture_output=True, text=True, check=True).stdout)


def stamp(t: float) -> str:
    t = int(t)
    return f"{t // 60}:{t % 60:02d}" if t < 3600 else f"{t // 3600}:{t % 3600 // 60:02d}:{t % 60:02d}"


def playlist(code: str) -> str:
    if code in STORY:
        return "HACTU8: the story of Big Field (watch in order)"
    n = int(code[1:])
    if n <= 18:
        return "HACTU8 labs: Lamb learns to talk"
    # "Lamb gets hands" (labs 19-55) is split into parts that follow the learning path's order.
    for last, part in HANDS_PARTS:
        if n <= last:
            return part
    if 61 <= n <= 76:
        return "HACTU8 labs: hybrid attacks"
    return "HACTU8 labs: Lamb gets a purse" if n <= 59 else "HACTU8 labs: more from Big Field"


HANDS_PARTS = [
    (25, "HACTU8 labs: Lamb gets hands, part 1: agents and their tools"),
    (33, "HACTU8 labs: Lamb gets hands, part 2: the gateway"),
    (39, "HACTU8 labs: Lamb gets hands, part 3: memory and other agents"),
    (48, "HACTU8 labs: Lamb gets hands, part 4: MCP servers, worms and model theft"),
    (55, "HACTU8 labs: Lamb gets hands, part 5: instruction files, browsers and sandboxes"),
]


DIRECT_CREDITS = "Narration: synthetic voice (Microsoft Andrew neural voice)."
DIRECT_LISTS = {"E0": "HACTU8 direct: start here", "LLM": "HACTU8 direct: OWASP Top 10 for LLM Applications",
                "ASI": "HACTU8 direct: OWASP Top 10 for Agentic Applications", "AGX": "HACTU8 direct: agentic gateway labs",
                "HX": "HACTU8 direct: beyond the Top 10", "HY": "HACTU8 direct: hybrid attacks"}
# The HACTU8 labs beyond the OWASP lists, grouped by what they attack.
HX_LISTS = {
    "HACTU8 direct: prompt injection and jailbreaks": ["HX01", "HX02", "HX06", "HX08", "HX14"],
    "HACTU8 direct: attacks on models and training data": ["HX07", "HX09", "HX10", "HX18", "HX19", "HX20",
                                                           "HX27", "HX29", "HX31"],
    "HACTU8 direct: MCP servers": ["HX03", "HX04", "HX05", "HX16", "HX17"],
    "HACTU8 direct: agents, skills and browsers": ["HX15", "HX22", "HX23", "HX24", "HX25", "HX26", "HX28", "HX30"],
    "HACTU8 direct: agent payments and scoring": ["HX11", "HX12", "HX13", "HX21"],
}


def direct_playlist(code: str, rid: str) -> str:
    if code == "E0":
        return DIRECT_LISTS["E0"]
    for name, ids in HX_LISTS.items():
        if rid in ids:
            return name
    return DIRECT_LISTS[re.match(r"[A-Z]+", rid).group(0)]  # a new HX lab lands in "beyond the Top 10"


def first_line(scenes) -> str:
    for _, paras in scenes:
        for p in paras:
            if not p.startswith("Lab "):
                return p
    return ""


def main() -> None:
    global OUT
    track = sys.argv[sys.argv.index("--track") + 1] if "--track" in sys.argv else None
    if track:  # v3
        os.environ["HACTU8_TRACK"] = track
        OUT = OUT / track
        sys.path.insert(0, str(HERE))
        from tracker import v3_files, SECTIONS
        files = v3_files(track)  # section videos (B*) included: they open their section's playlist
    else:
        SECTIONS = {}
        files = sorted((VIDEO / "scripts/story").glob("S*.md")) + list((VIDEO / "scripts").glob("E0-*.md")) \
            + sorted((VIDEO / "scripts/labs").glob("L*.md"))
    direct = track == "direct"
    rows = []
    for order, f in enumerate(files, 1):
        code = f.stem.split("-")[0]
        title, scenes = parse(f)
        name = export_name(code, title)
        mp4 = OUT / "export" / f"{name}.mp4"
        if not mp4.exists():
            continue
        # Chapters: scene starts, from the built scene audio plus the gap after each scene.
        # YouTube drops every chapter if any is under 10 s, so a short scene joins the one before.
        t, marks = 0.0, []
        for i, (scene_name, _) in enumerate(scenes, 1):
            a = OUT / f.stem / f"scene-{i:02d}.mp3"
            d = (dur(a) if a.exists() else 0) + GAP
            if marks and d < 10:
                marks[-1][2] += d
            else:
                marks.append([t, scene_name, d])
            t += d
        while len(marks) > 1 and marks[-1][2] < 10:
            marks[-2][2] += marks.pop()[2]
        chapters = [f"{stamp(m[0])} {m[1]}" for m in marks] if len(marks) >= 3 else []
        text = f.read_text()
        src = re.search(r"Source: `([^`]+)`", text)
        lesson = f"{REPO_URL}/blob/{BRANCH}/{src.group(1)}" if src and src.group(1).startswith("modules/") else ""
        nice = re.sub(r"^[A-Z]+\d+:\s*", "", title)
        yt_title = (f"The story, part {STORY.index(code) + 1}: {nice} | HACTU8" if code in STORY[:-1] else
                    f"How a HACTU8 lab works | HACTU8" if code == "E0" else f"Lab {code[1:]}: {nice} | HACTU8")
        plist = playlist(code)
        if direct:
            rid, _, rest = nice.partition(" ")
            yt_title = ("How a HACTU8 lab works (no fluff) | HACTU8" if code == "E0"
                        else f"{rid}: {rest} (no fluff) | HACTU8")
            plist = DIRECT_LISTS[SECTIONS[code]] if code in SECTIONS else direct_playlist(code, rid)
        if code.startswith("B"):
            yt_title = f"{nice}: what the labs show{' (no fluff)' if direct else ''} | HACTU8"
        hook = captionable(speakable(first_line(scenes)))
        lab_id = re.match(r"([A-Z]+\d+)", nice)
        desc = "\n".join(x for x in [
            hook, "", ABOUT, "", labs_about(lab_id.group(1) if lab_id and code not in STORY else ""), "",
            f"Try this lab yourself: {lesson}" if lesson else f"Get HACTU8 (latest release): {REPO_URL}/releases/latest",
            "" if not lesson else f"Get HACTU8 (latest release): {REPO_URL}/releases/latest", "",
            *(["Chapters", *chapters, ""] if chapters else []), DIRECT_CREDITS if direct else CREDITS,
        ] if x is not None)
        desc = re.sub(r"\n{3,}", "\n\n", desc)
        tags = ["HACTU8", "OWASP", "AI security", "LLM security", "prompt injection", "AI red teaming",
                "AI agents", "cybersecurity"]
        m = re.match(r"([A-Z]+\d+)", nice)
        if m:
            tags.insert(2, m.group(1))
        sheet = mp4.with_suffix(".youtube.txt")
        sheet.write_text(
            f"TITLE\n{yt_title}\n\nPLAYLIST\n{plist}\n\nUPLOAD ORDER\n{order}\n\n"
            f"DESCRIPTION\n{desc}\n\nTAGS\n{', '.join(tags)}\n\nCAPTIONS\n{mp4.with_suffix('.srt').name} (English)\n\n"
            f"THUMBNAIL\n{mp4.with_suffix('.jpg').name}\n\nAUDIENCE\nNot made for kids.\n")
        thumb = mp4.with_suffix(".jpg")
        pic = next(iter(sorted((OUT / f.stem / "media").glob("scene-0[1-9].png"))), None) if (OUT / f.stem / "media").exists() else None
        if pic and not thumb.exists():
            subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(pic), "-vf", "scale=1280:720:force_original_aspect_ratio=increase,crop=1280:720",
                            "-q:v", "3", str(thumb)], check=True)
        rows.append({"order": order, "file": mp4.name, "title": yt_title, "playlist": plist,
                     "captions": mp4.with_suffix(".srt").name, "thumbnail": thumb.name if thumb.exists() else "",
                     "sheet": sheet.name})
        print(f"  {sheet.name}")
    # The long cut is on hold until someone asks for it (user, 2026-12-22): add --with-long-cut to include it.
    cut = next(iter(sorted((OUT / "export").glob("00 - *.mp4"))), None) if "--with-long-cut" in sys.argv else None
    if cut:  # the long cut: the seven parts back to back, one chapter per part
        parts = sorted((OUT / "export").glob("0[1-7] - *.mp4"))
        t, chapters = 0.0, []
        for part in parts:
            chapters.append(f"{stamp(t)} {re.sub(r'^0[1-7] - ', '', part.stem)}")
            t += dur(part)
        yt_title = "Start here: the HACTU8 story and how a lab works | HACTU8"
        desc = "\n".join([
            "The whole story of Big Field Jumpers Co. and its lamb, then how a HACTU8 lab works, in one video.", "",
            ABOUT, "", f"Get HACTU8 (latest release): {REPO_URL}/releases/latest", "", "Chapters", *chapters, "", CREDITS])
        tags = ["HACTU8", "OWASP", "AI security", "LLM security", "prompt injection", "AI red teaming",
                "AI agents", "cybersecurity"]
        sheet = cut.with_suffix(".youtube.txt")
        thumb = cut.with_suffix(".jpg")
        first = next(iter(sorted((OUT / "export").glob("01 - *.jpg"))), None)
        if first and not thumb.exists():
            thumb.write_bytes(first.read_bytes())
        sheet.write_text(
            f"TITLE\n{yt_title}\n\nPLAYLIST\nHACTU8: start here\n\nUPLOAD ORDER\n0 (first)\n\n"
            f"DESCRIPTION\n{desc}\n\nTAGS\n{', '.join(tags)}\n\nCAPTIONS\n{cut.with_suffix('.srt').name} (English)\n\n"
            f"THUMBNAIL\n{thumb.name}\n\nAUDIENCE\nNot made for kids.\n")
        rows.insert(0, {"order": 0, "file": cut.name, "title": yt_title, "playlist": "HACTU8: start here",
                        "captions": cut.with_suffix(".srt").name, "thumbnail": thumb.name if thumb.exists() else "",
                        "sheet": sheet.name})
        print(f"  {sheet.name}")
    with (OUT / "export" / "upload-list.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["order", "file", "title", "playlist", "captions", "thumbnail", "sheet"])
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} videos ready to hand over in {OUT / 'export'}")


if __name__ == "__main__":
    main()
