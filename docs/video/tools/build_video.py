#!/usr/bin/env python3
"""Build HACTU8 video episodes from the voice-over scripts.

Voice: edge-tts (en-US-AndrewNeural, +4%; English only: the multilingual voice guessed
the language per paragraph and read some in French), one request per paragraph,
with retries. Picture and assembly: ffmpeg. Standard library only.

    python3 docs/video/tools/build_video.py docs/video/scripts/story/S1-big-field.md
    python3 docs/video/tools/build_video.py --cut start-here       # S1-S6 + E0 as one video
    python3 docs/video/tools/build_video.py --voice-only FILE...   # narration and captions only

Output goes to $HACTU8_VIDEO_OUT (default ~/Movies/hactu8-video), one folder per episode:
scene-NN.mp3, episode.mp3, episode.srt and, unless --voice-only, episode.mp4.

Picture per scene, first found wins, in the episode's media folder (--media, default
<out>/<episode>/media): scene-NN.mp4 (screen recording, trimmed or held on its last
frame to the narration), scene-NN.png/.jpg (still, slow zoom), else a dark title card
with the scene name. Scripts with an unfilled {{REAL: ...}} placeholder are refused
unless --allow-placeholders is given.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

VOICE = "en-US-AndrewNeural"
RATE = "+4%"
GAP = 0.6  # seconds of silence between scenes
W, H, FPS = 1920, 1080, 30
BG = "0x0d1117"  # dark background for title cards

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
CUTS = {
    "start-here": [
        "story/S1-big-field.md", "story/S2-too-much-paper.md",
        "story/S3-a-lamb-at-the-gate.md", "story/S4-the-people.md",
        "story/S5-the-wolf.md", "story/S6-the-year-ahead.md",
        "E0-how-a-lab-works.md",
    ],
}

_ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split()
_TENS = {2: "twenty", 3: "thirty", 4: "forty", 5: "fifty"}


def _num(n: int) -> str:
    if n < 20:
        return _ONES[n]
    t, o = divmod(n, 10)
    return _TENS[t] + ("" if o == 0 else "-" + _ONES[o])


def _id(m: re.Match) -> str:
    prefix, digits = m.group(1), m.group(2)
    letters = " ".join(prefix)
    if prefix in ("HX", "HY"):
        return f"{letters} {_num(int(digits))}"
    return f"{letters} {' '.join(_ONES[int(d)] for d in digits)}"


LEXICON = [
    (re.compile(r"\bHACTU8\b"), "hack-tu-ate"),
    (re.compile(r"\bOWASP\b"), "Oh-wasp"),
    (re.compile(r"\bOllama\b", re.I), "Oh-llama"),
    (re.compile(r"\bx402\b"), "x four oh two"),
    (re.compile(r"\bProtectoGW\b", re.I), "Protecto G W"),
    (re.compile(r"\bskim(s?)\b"), r"skimm\1"),  # still read as "skeem" (2026-12-23): avoid "skim" in scripts; see README
    (re.compile(r"\b(LLM|ASI|AGX|HX|HY)(\d{2})\b"), _id),
    (re.compile(r"\b(ASI|AGX|HX|HY)\b"), lambda m: " ".join(m.group(1))),  # a bare prefix: "HX labs"
]


def speakable(text: str) -> str:
    for pat, rep in LEXICON:
        text = pat.sub(rep, text)
    return text


_NUM_WORDS = {w: i for i, w in enumerate(_ONES)} | {
    f"{t}-{o}" if o else t: n * 10 + (_ONES.index(o) if o else 0)
    for n, t in _TENS.items() for o in [""] + _ONES[1:10]
}


def captionable(text: str) -> str:
    """Undo the pronunciation spellings so captions show the names as written."""
    text = text.replace("hack-tu-ate", "HACTU8").replace("Oh-wasp", "OWASP").replace("Oh-llama", "Ollama").replace("x four oh two", "x402").replace("Protecto G W", "ProtectoGW")
    text = re.sub(r"\bskimm(s?)\b", r"skim\1", text)
    text = re.sub(r"\bH (X|Y) ([a-z-]+)\b", lambda m: f"H{m.group(1)}{_NUM_WORDS[m.group(2)]:02d}" if m.group(2) in _NUM_WORDS else m.group(0), text)
    digit = "|".join(_ONES[:10])
    text = re.sub(rf"\b(L L M|A S I|A G X) ({digit}) ({digit})\b",
                  lambda m: m.group(1).replace(" ", "") + str(_ONES.index(m.group(2))) + str(_ONES.index(m.group(3))), text)
    text = re.sub(r"\b(A S I|A G X|H X|H Y)\b", lambda m: m.group(1).replace(" ", ""), text)
    return text


def parse(path: Path) -> tuple[str, list[tuple[str, list[str]]]]:
    """Return (title, [(scene name, [paragraphs])])."""
    title, scenes = path.stem, []
    for block in re.split(r"\n\s*\n", path.read_text()):
        b = block.strip()
        if not b:
            continue
        if b.startswith("# "):
            title = b[2:].splitlines()[0].strip()
            continue
        m = re.match(r"##\s+Scene\s+\d+:\s*(.*)", b)
        if m:
            scenes.append((m.group(1).strip(), []))
            continue
        if b[0] in "[{#|-`" or b.startswith(("Target:", "Source")) or not scenes:
            continue
        scenes[-1][1].append(" ".join(b.split()))
    return title, scenes


def run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def duration(path: Path) -> float:
    out = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
        check=True, capture_output=True, text=True,
    ).stdout
    return float(out.strip())


def tts(text: str, mp3: Path, srt: Path, tries: int = 60) -> None:
    txt = mp3.with_suffix(".txt")
    words = speakable(text)
    voice = mp3.with_suffix(".voice")  # which voice made the audio: a new voice re-records everything
    if (mp3.exists() and mp3.stat().st_size > 0 and srt.exists() and txt.exists() and txt.read_text() == words
            and voice.exists() and voice.read_text() == VOICE):
        return  # same words and voice as an earlier build: reuse its audio
    txt.write_text(words)
    voice.unlink(missing_ok=True)
    mp3.unlink(missing_ok=True)
    for attempt in range(1, tries + 1):
        try:
            subprocess.run(
                ["edge-tts", "--voice", VOICE, f"--rate={RATE}", "--file", str(txt),
                 "--write-media", str(mp3), "--write-subtitles", str(srt)],
                check=True, capture_output=True, timeout=30,
            )
            if mp3.stat().st_size > 0:
                voice.write_text(VOICE)
                return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
        # Often 4 in 10 calls fail at once with no audio, on a bad night 2 in 3, and a later one
        # works: keep retrying fast, and back off only when it looks like a real outage.
        time.sleep(2 if attempt < 40 else 60)
    sys.exit(f"edge-tts gave no audio after {tries} tries: {txt}")


def _ts(t: float) -> str:
    ms = round(t * 1000)
    h, ms = divmod(ms, 3_600_000)
    m, ms = divmod(ms, 60_000)
    s, ms = divmod(ms, 1000)
    return f"{h:02d}:{m:02d}:{s:02d},{ms:03d}"


def _srt_cues(path: Path) -> list[tuple[float, float, str]]:
    def secs(s: str) -> float:
        h, m, rest = s.replace(".", ",").split(":")
        sec, ms = rest.split(",")
        return int(h) * 3600 + int(m) * 60 + int(sec) + int(ms) / 1000
    cues = []
    for block in re.split(r"\n\s*\n", path.read_text().strip()):
        lines = block.splitlines()
        for i, line in enumerate(lines):
            if "-->" in line:
                a, b = (x.strip() for x in line.split("-->"))
                cues.append((secs(a), secs(b), " ".join(lines[i + 1:])))
                break
    return cues


def silence(path: Path, secs: float) -> None:
    run(["ffmpeg", "-y", "-f", "lavfi", "-i", "anullsrc=r=24000:cl=mono", "-t", str(secs),
         "-c:a", "libmp3lame", "-q:a", "9", str(path)])


def concat_audio(parts: list[Path], out: Path, normalise: bool = False) -> None:
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        for p in parts:
            f.write(f"file '{p}'\n")
        lst = f.name
    cmd = ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", lst]
    if normalise:
        cmd += ["-af", "loudnorm=I=-16:TP=-1.5", "-ar", "44100", "-b:a", "160k"]
    else:
        cmd += ["-c", "copy"]
    run(cmd + [str(out)])
    os.unlink(lst)


def picture(media: Path, n: int, name: str, secs: float, out: Path) -> None:
    vf_fit = f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2:color={BG},fps={FPS},format=yuv420p"
    clip = media / f"scene-{n:02d}.mp4"
    still = next((media / f"scene-{n:02d}{e}" for e in (".png", ".jpg") if (media / f"scene-{n:02d}{e}").exists()), None)
    if clip.exists():
        # Hold the last frame if the recording is shorter than the narration.
        run(["ffmpeg", "-y", "-i", str(clip), "-an", "-vf", f"{vf_fit},tpad=stop_mode=clone:stop_duration={secs}",
             "-t", f"{secs:.3f}", "-c:v", "libx264", "-preset", "medium", "-crf", "20", str(out)])
    elif still and ((media.parent.name[:1] in "LEB" and n > 1) or "direct" in media.parts):
        # A lab's text card (console, diagram, table; on the direct track also the opening
        # title card): hold it still and sharp. A slow zoom resamples small text on every
        # frame, blurs it and crops the card's footer and right edge.
        run(["ffmpeg", "-y", "-loop", "1", "-framerate", str(FPS), "-i", str(still), "-vf", vf_fit,
             "-t", f"{secs:.3f}", "-c:v", "libx264", "-preset", "medium", "-tune", "stillimage", "-crf", "14", str(out)])
    elif still:
        frames = int(secs * FPS) + 1
        run(["ffmpeg", "-y", "-loop", "1", "-i", str(still), "-vf",
             f"scale={W * 2}:{H * 2}:force_original_aspect_ratio=increase,crop={W * 2}:{H * 2},"
             f"zoompan=z='min(1+0.0004*on,1.08)':d={frames}:s={W}x{H}:fps={FPS},format=yuv420p",
             "-t", f"{secs:.3f}", "-c:v", "libx264", "-preset", "medium", "-crf", "20", str(out)])
    else:
        # Title card. Homebrew's ffmpeg has no drawtext, so the text is drawn by a Swift helper.
        card = out.with_suffix(".png")
        if shutil.which("swift"):
            run(["swift", str(HERE / "title_card.swift"), name, str(card)])
        if card.exists():
            run(["ffmpeg", "-y", "-loop", "1", "-framerate", str(FPS), "-i", str(card), "-vf", vf_fit,
                 "-t", f"{secs:.3f}", "-c:v", "libx264", "-preset", "medium", "-crf", "20", str(out)])
        else:  # no Swift: a plain dark frame
            run(["ffmpeg", "-y", "-f", "lavfi", "-i", f"color=c={BG}:s={W}x{H}:r={FPS}", "-vf", "format=yuv420p",
                 "-t", f"{secs:.3f}", "-c:v", "libx264", "-preset", "medium", "-crf", "20", str(out)])


STORY_ORDER = ["S1", "S2", "S3", "S4", "S5", "S6", "E0"]  # watched in this order


def export_name(code: str, title: str) -> str:
    """File name for the finished video. Story episodes are numbered 01-07 because their order
    carries the story; the long cut is 00; labs keep their learning-path number."""
    title = re.sub(r"^[A-Z]+\d+:\s*", "", title)
    if os.environ.get("HACTU8_TRACK") == "direct":
        # v3's direct path ("no fluff"): its own names, so both paths can sit on one channel. Labs go by their
        # OWASP or HACTU8 number ("LLM01 - Prompt Injection (no fluff)"), in that order.
        if code == "E0":
            name = f"00 - {title} (no fluff)"
        elif code.startswith("B"):
            name = f"Section - {title} (no fluff)"
        else:
            rid, _, rest = title.partition(" ")
            name = f"{rid} - {rest} (no fluff)"
        return re.sub(r'[/:*?"<>|]', "-", name)
    if code in STORY_ORDER:
        name = f"{STORY_ORDER.index(code) + 1:02d} - {title}"
    elif code == "start-here":
        name = "00 - Start here (the story and how a lab works)"
    elif re.fullmatch(r"B\d{2}", code):  # a section opener, shown before that lab
        name = f"Section - {title}"
    elif re.fullmatch(r"L\d{2}", code):
        name = f"Lab {code[1:]} - {title}"
    else:
        name = title
    return re.sub(r'[/:*?"<>|]', "-", name)


def build(scripts: list[Path], name: str, out_root: Path, media: Path | None,
          voice_only: bool, allow_placeholders: bool) -> Path:
    scenes: list[tuple[str, list[str]]] = []
    for s in scripts:
        if "{{REAL" in s.read_text() and not allow_placeholders:
            sys.exit(f"{s}: has an unfilled {{{{REAL: ...}}}} placeholder; fill it from the recorded runs first")
        scenes += parse(s)[1]
    out = out_root / name
    work = out / "work"
    work.mkdir(parents=True, exist_ok=True)
    gap = work / "gap.mp3"
    silence(gap, GAP)

    scene_audio, cues, t = [], [], 0.0
    for i, (scene_name, paras) in enumerate(scenes, 1):
        parts = []
        for j, p in enumerate(paras, 1):
            mp3, srt = work / f"s{i:02d}p{j:02d}.mp3", work / f"s{i:02d}p{j:02d}.srt"
            tts(p, mp3, srt)
            for a, b, txt in _srt_cues(srt):
                cues.append((t + a, t + b, captionable(txt)))
            t += duration(mp3)
            parts.append(mp3)
            if j < len(paras):
                parts.append(gap)
                t += GAP
        scene_mp3 = out / f"scene-{i:02d}.mp3"
        concat_audio(parts, scene_mp3)
        scene_audio.append((scene_name, scene_mp3))
        t += GAP  # gap after each scene
        print(f"  scene {i:02d} {duration(scene_mp3):6.1f}s  {scene_name}")

    all_parts = [p for _, mp3 in scene_audio for p in (mp3, gap)]
    episode_mp3 = out / "episode.mp3"
    concat_audio(all_parts, episode_mp3, normalise=True)
    (out / "episode.srt").write_text(
        "".join(f"{k}\n{_ts(a)} --> {_ts(b)}\n{txt}\n\n" for k, (a, b, txt) in enumerate(cues, 1))
    )
    print(f"  voice {duration(episode_mp3) / 60:.1f} min -> {episode_mp3}")
    if voice_only:
        return out

    media = media or out / "media"
    clips = []
    for i, (scene_name, mp3) in enumerate(scene_audio, 1):
        clip = work / f"v{i:02d}.mp4"
        picture(media, i, scene_name, duration(mp3) + GAP, clip)
        clips.append(clip)
    silent = work / "picture.mp4"
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.writelines(f"file '{c}'\n" for c in clips)
        lst = f.name
    run(["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", lst, "-c", "copy", str(silent)])
    os.unlink(lst)
    mp4 = out / "episode.mp4"
    run(["ffmpeg", "-y", "-i", str(silent), "-i", str(episode_mp3), "-c:v", "copy", "-c:a", "aac",
         "-b:a", "192k", "-shortest", "-movflags", "+faststart", str(mp4)])
    print(f"  video -> {mp4}")
    code = name.split("-")[0] if name != "start-here" else name
    title = parse(scripts[0])[0] if len(scripts) == 1 else ""
    export = out_root / "export" / f"{export_name(code, title)}.mp4"
    export.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(mp4, export)
    shutil.copyfile(out / "episode.srt", export.with_suffix(".srt"))
    print(f"  export -> {export}")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scripts", nargs="*", type=Path, help="episode script files")
    ap.add_argument("--cut", choices=sorted(CUTS), help="build a multi-episode cut as one video")
    ap.add_argument("--out", type=Path, default=Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser())
    ap.add_argument("--media", type=Path, help="folder with scene-NN.mp4/.png pictures")
    ap.add_argument("--voice-only", action="store_true", help="narration and captions only, no video")
    ap.add_argument("--allow-placeholders", action="store_true", help="build drafts with {{REAL: ...}} still in them")
    a = ap.parse_args()
    for tool in ("edge-tts", "ffmpeg", "ffprobe"):
        if not shutil.which(tool):
            sys.exit(f"{tool} not found on PATH")
    if a.cut:
        print(f"{a.cut}:")
        build([SCRIPTS / s for s in CUTS[a.cut]], a.cut, a.out, a.media, a.voice_only, a.allow_placeholders)
    if not a.scripts and not a.cut:
        ap.error("give script files or --cut")
    for s in a.scripts:
        print(f"{s.stem}:")
        build([s], s.stem, a.out, a.media, a.voice_only, a.allow_placeholders)


if __name__ == "__main__":
    main()
