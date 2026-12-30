#!/usr/bin/env python3
"""Compare the videos on the HACTU8 YouTube channel with the latest local builds and flag what needs updating.

    python3 docs/video/tools/youtube_check.py                     # both versions, full check (a few minutes)
    python3 docs/video/tools/youtube_check.py --track story       # Story Mode only ("direct": Lab Mode only)
    python3 docs/video/tools/youtube_check.py --only "Lab 09"     # file names that start with this (repeatable)
    python3 docs/video/tools/youtube_check.py --details           # every difference in words, not just its kind
    python3 docs/video/tools/youtube_check.py --csv report.csv    # also write this one check to its own spreadsheet

Read only: it changes nothing on YouTube and needs no sign-in, because it reads the channel's public pages. So it
cannot see private or unlisted videos; those are listed as "not public".

A full check (no --track or --only) also writes youtube-check.js into the hand-over folder: reload the review page
there and open its YouTube tab to see the result.

Every check also refreshes youtube-tracker.csv in the hand-over folder (or --tracker), one row per video, where the
reviewer and the uploader follow each other's progress. The check owns the columns next_step to last_checked. These are
people's, and are kept, as is any column someone adds:
  reviewer   review (to review, reviewed, needs changes), reviewed_on, review_notes
  uploader   upload (to upload, uploaded), uploaded_on, upload_notes
The one exception: when a video is rebuilt, "reviewed" becomes "review again" and "uploaded" becomes "upload again".
A link typed in for an unlisted video is kept too. next_step is as of last_checked. Close the file before a check.

What it compares, for each video in the hand-over folder's upload-list.csv files:
- the video itself: its length, and its pictures against the small preview frames YouTube makes every few seconds.
  The upload date is not trusted: an old copy can be uploaded after a new one was built;
- title, description (with its chapters and links), tags, thumbnail, uploaded captions and playlist.

Verdicts:
  REPLACE     the video on YouTube is not the latest build (length or pictures differ): upload the new file
  REVIEW      the pictures could not be compared and the local file is newer than the upload: compare them by eye
  DETAILS     the video matches, but the title, description, tags, thumbnail, captions or playlist differ
  NOT PUBLIC  not found among the channel's public videos: not uploaded yet, or private or unlisted
  UNCHECKED   YouTube did not give this video's details: run the check again
  OK          nothing found to update
Limits: the sound is not compared (only its length), and a picture change that is very small, or on screen for less
than about 15 seconds, can be missed.

YouTube cannot swap the file of an existing video: REPLACE means a new upload (new link), then removing the old one.

Exit code: 0 nothing to update, 1 something is flagged, 2 the check itself failed or was incomplete.
Standard library only; ffmpeg (with ffprobe) is required.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import difflib
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CHANNEL = "UCPnD1Sxe-tAVdt8i3OORJzw"  # youtube.com/@HACTU8
_here = Path(__file__).resolve().parent
FOLDER = _here if (_here / "Whimsical").is_dir() else Path(
    os.environ.get("HACTU8_VIDEO_HANDOVER", "/Volumes/DockerDisk/HACTU8 videos for YouTube (v3)"))
TRACKS = {"story": "Whimsical", "direct": "No fluff"}  # the hand-over folder's track folders
MODES = {"story": "Story Mode", "direct": "Lab Mode"}  # what people call them, on the channel too
LENGTH_SLACK = 1.5  # seconds; YouTube reports whole seconds
THUMB_LIMIT = 12.0  # mean grey-level difference (0-255) above which two thumbnails are different pictures
# Comparing pictures, at 80x45 greys. Measured on 59 labs on 2026-12-28: scenes that were the same had 0% of their
# pixels off by more than PIXEL_OFF, changed ones 2.9% or more. A run of FRAMES_OFF ignores a cut caught mid-change.
W, H, PIXEL_OFF, SHARE_OFF, FRAMES_OFF = 80, 45, 40, 0.015, 3
ORDER = ["REPLACE", "REVIEW", "DETAILS", "NOT PUBLIC", "UNCHECKED", "OK"]
TRACKER = "youtube-tracker.csv"
CHECK_COLS = ["next_step", "verdict", "version", "file", "youtube", "uploaded", "reasons", "built", "build_id", "last_checked"]
PEOPLE_COLS = ["review", "reviewed_on", "review_notes", "upload", "uploaded_on", "upload_notes"]
_CAFILE = os.environ.get("SSL_CERT_FILE") or ("/etc/ssl/cert.pem" if Path("/etc/ssl/cert.pem").exists() else None)
SSL_CTX = ssl.create_default_context(cafile=_CAFILE)


class CheckFailed(Exception):
    pass


# ---------- YouTube's public pages ----------

def fetch(url: str, tries: int = 4, post: dict | None = None) -> bytes:
    req = urllib.request.Request(url, json.dumps(post).encode() if post else None, {
        "User-Agent": "Mozilla/5.0", "Accept-Language": "en", "Cookie": "SOCS=CAI",
        **({"Content-Type": "application/json"} if post else {})})
    for k in range(tries):
        try:
            with urllib.request.urlopen(req, context=SSL_CTX, timeout=60) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code != 429 and e.code < 500:
                raise
            err: Exception = e
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            err = e
        if k + 1 < tries:
            time.sleep(3 * 2 ** k)
    raise err


def page(url: str, name: str, tries: int = 4) -> tuple[dict, str]:
    """The data in a YouTube page. Now and then a page comes back without it, so that is tried again."""
    for k in range(tries):
        html = fetch(url).decode()
        m = re.search(name + r"\s*=\s*(?=\{)", html)
        if m:
            return json.JSONDecoder().raw_decode(html, m.end())[0], html
        if k + 1 < tries:
            time.sleep(3 * 2 ** k)
    raise CheckFailed(f"{url} has no {name}: YouTube's layout changed, or it is refusing automated reads for now")


def find(o, key: str):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == key:
                yield v
            yield from find(v, key)
    elif isinstance(o, list):
        for v in o:
            yield from find(v, key)


def playlist(pid: str) -> tuple[list[str], int | None]:
    """The video ids in a playlist, and how many YouTube says it holds."""
    data, html = page(f"https://www.youtube.com/playlist?list={pid}", "ytInitialData")
    said = re.search(r'"stats":\[\{"runs":\[\{"text":"([\d,]+)"\}', html)
    version = re.search(r'"INNERTUBE_CLIENT_VERSION":"([^"]+)"', html)
    ids: list[str] = []
    while True:
        got = [v.get("videoId") or v.get("contentId") for k in ("playlistVideoRenderer", "lockupViewModel")
               for v in find(data, k)]
        new = [i for i in dict.fromkeys(got) if i and i not in ids]
        ids += new
        more = next((t for k in ("continuationItemViewModel", "continuationItemRenderer") for c in find(data, k)
                     for t in find(c, "token")), None)
        if not new or not more or not version:  # a page holds 100 videos; the caller checks the count
            break
        data = json.loads(fetch("https://www.youtube.com/youtubei/v1/browse?prettyPrint=false", post={
            "context": {"client": {"clientName": "WEB", "clientVersion": version[1], "hl": "en"}}, "continuation": more}))
    return ids, int(said[1].replace(",", "")) if said else None


def playlists() -> dict[str, str]:
    data = page(f"https://www.youtube.com/channel/{CHANNEL}/playlists", "ytInitialData")[0]
    out = {}
    for v in find(data, "lockupViewModel"):
        title = next((t["content"] for t in find(v, "title") if isinstance(t, dict) and "content" in t), "")
        if str(v.get("contentId", "")).startswith("PL"):
            out[v["contentId"]] = title
    return out


def details(vid: str) -> dict | None:
    """One public video's details, or None when YouTube does not give them."""
    try:
        p = page(f"https://www.youtube.com/watch?v={vid}", "ytInitialPlayerResponse")[0]
    except (CheckFailed, OSError):
        return None
    d = p.get("videoDetails")
    when = next(find(p.get("microformat", {}), "uploadDate"), None) or next(
        find(p.get("microformat", {}), "publishDate"), None)
    if not d or not when:
        return None
    up = dt.datetime.fromisoformat(when)
    return {"id": vid, "title": d["title"], "seconds": int(d["lengthSeconds"]), "description": d.get("shortDescription", ""),
            "tags": d.get("keywords", []), "uploaded": up if up.tzinfo else up.replace(tzinfo=dt.timezone.utc),
            "frames": next(find(p.get("storyboards", {}), "spec"), None),
            "captions": any(t.get("kind") != "asr" for ts in find(p.get("captions", {}), "captionTracks") for t in ts)}


# ---------- the local builds ----------

def sheet(path: Path) -> dict:
    """Parse a .youtube.txt sheet: blocks headed by an all-caps line (as youtube_publish.py does)."""
    out, key = {}, None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.isupper() and line.strip() and not line.startswith(" "):
            key = line.strip()
            out[key] = []
        elif key:
            out[key].append(line)
    return {k: "\n".join(v).strip() for k, v in out.items()}


def local(folder: Path, tracks: list[str], only: list[str]) -> list[dict]:
    out = []
    for track in tracks:
        d = folder / TRACKS[track]
        if not (d / "upload-list.csv").exists():
            raise CheckFailed(f"No upload-list.csv in {d} (is the drive connected? --folder sets the place)")
        with (d / "upload-list.csv").open(encoding="utf-8", newline="") as fh:
            for r in csv.DictReader(fh):
                stem = Path(r["file"]).stem
                if only and not any(stem.lower().startswith(o.lower()) for o in only):
                    continue
                s = sheet(d / r["sheet"])
                out.append({**r, "track": track, "dir": d, "stem": stem, "description": s.get("DESCRIPTION", ""),
                            "tags": [t.strip() for t in s.get("TAGS", "").split(",") if t.strip()]})
    return out


def length(p: Path) -> float:
    r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(p)],
                       capture_output=True, text=True)
    try:
        return float(r.stdout.strip())
    except ValueError:
        raise CheckFailed(f"Cannot read the length of {p}") from None


# ---------- comparing ----------

def plain(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def loose(title: str) -> str:
    """A title without its decoration, so a video whose title was edited is still recognised."""
    return re.sub(r"[^a-z0-9]+", " ", re.sub(r"\|?\s*HACTU8\s*$", "", title, flags=re.I).lower()).strip()


def lab_key(title: str) -> str | None:
    """Which lab and version a title is for, e.g. 'HX09' or 'HX09 Lab Mode'."""
    m = re.search(r"\b(LLM|ASI|HX|AGX|HY)(\d\d)\b", title)
    return m[0] + (" Lab Mode" if re.search("no fluff|lab mode", title, re.I) else "") if m else None


def candidates(r: dict, videos: list[dict]) -> list[dict]:
    """The channel's videos for a local one, best rule first; several means an old copy is still up."""
    exact = [v for v in videos if v["title"] in (r["title"], r["stem"])]
    key = lab_key(r["title"])
    same = [v for v in videos if key and lab_key(v["title"]) == key]
    alike = [v for v in videos if loose(v["title"]) in (loose(r["title"]), loose(r["stem"]))]
    return list({v["id"]: v for v in exact + same + alike}.values())


def grey(data: bytes | Path, crop: str = "") -> bytes | None:
    src = ["-i", "pipe:0"] if isinstance(data, bytes) else ["-i", str(data)]
    r = subprocess.run(["ffmpeg", "-v", "error", *src, "-vf", f"{crop}scale=64:36,format=gray", "-frames:v", "1",
                        "-f", "rawvideo", "pipe:1"], input=data if isinstance(data, bytes) else None, capture_output=True)
    return r.stdout if len(r.stdout) == 64 * 36 else None


def thumb_diff(vid: str, mine: Path) -> float | None:
    """How different the two thumbnails look, or None when that cannot be told."""
    for name, crop in (("maxresdefault", ""), ("hqdefault", "crop=iw:iw*9/16,")):  # hqdefault has black bars
        try:
            a = grey(fetch(f"https://i.ytimg.com/vi/{vid}/{name}.jpg"), crop)
        except OSError:
            continue
        b = grey(mine)
        return sum(abs(x - y) for x, y in zip(a, b)) / len(a) if a and b else None
    return None


def pictures(spec: str, mine: Path) -> list[tuple[float, float]] | None:
    """The stretches (start, end in seconds) where the video on YouTube shows something else; None if unknown."""
    def raw(args: list[str], data: bytes | None = None) -> bytes:
        return subprocess.run(["ffmpeg", "-v", "error", *args, "-f", "rawvideo", "pipe:1"], input=data,
                              capture_output=True).stdout
    try:  # base|level|level...: each level is width#height#frames#columns#rows#milliseconds#name#signature
        base, *levels = spec.split("|")
        _, _, n, cols, rows, ms, name, sig = levels[-1].split("#")
        n, cols, rows, ms = int(n), int(cols), int(rows), int(ms)
        if not ms:
            return None
        live: list[bytes] = []
        for m in range(-(-n // (cols * rows))):
            url = base.replace("$L", str(len(levels) - 1)).replace("$N", name.replace("$M", str(m))) + "&sigh=" + sig
            grid = raw(["-i", "pipe:0", "-vf", f"scale={W * cols}:-1:flags=area:out_range=pc,format=gray"], fetch(url))
            for t in range(min(cols * rows, n - m * cols * rows)):
                x, y = t % cols * W, t // cols * H
                live.append(b"".join(grid[(y + k) * W * cols + x:(y + k) * W * cols + x + W] for k in range(H)))
    except (ValueError, OSError):
        return None
    film = raw(["-i", str(mine), "-vf", f"fps=2,scale={W}:{H}:flags=area:out_range=pc,format=gray"])
    film_n = len(film) // (W * H)
    if not film_n or sum(len(f) == W * H for f in live) < 0.9 * n:
        return None
    runs, run = [], []
    for k, f in enumerate(live):
        near = range(max(0, k * ms // 500 - 4), min(film_n, k * ms // 500 + 5))  # YouTube's frame may be up to 2 s off
        off = len(f) == W * H and bool(near) and min(
            sum(abs(p - q) > PIXEL_OFF for p, q in zip(f, film[j * W * H:(j + 1) * W * H])) for j in near) > SHARE_OFF * W * H
        if off:
            run.append(k * ms / 1000)
        if run and (not off or k == len(live) - 1):
            if len(run) >= FRAMES_OFF:
                runs.append((run[0], run[-1] + ms / 1000))
            run = []
    return runs


def text_changes(live: str, mine: str) -> str:
    a, b = ([plain(x) for x in t.splitlines() if x.strip()] for t in (live, mine))
    out = []
    for op, i, j, k, m in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if op == "equal":
            continue
        old, new = " / ".join(a[i:j]), " / ".join(b[k:m])
        same = len(os.path.commonprefix([old, new]))
        cut = max(0, same - 25)  # start just before the first difference
        out += [f"{who} {'...' if cut and x else ''}{x[cut:cut + 110]}{'...' if len(x) > cut + 110 else ''}" if x
                else f"{who} (nothing)" for who, x in (("on YouTube:", old), ("should be: ", new))]
    return "\n".join(out)


def compare(r: dict, v: dict, lists: dict[str, set[str]]) -> tuple[str, list[tuple[str, str]]]:
    """The verdict, and each difference as (its kind, the details)."""
    f = r["dir"] / r["file"]
    secs, built = length(f), dt.datetime.fromtimestamp(f.stat().st_mtime, dt.timezone.utc)
    verdict, why = "OK", []
    if abs(secs - v["seconds"]) > LENGTH_SLACK:
        verdict = "REPLACE"
        why.append(("length", f"{clock(v['seconds'])} on YouTube, {clock(secs)} in the latest build"))
    else:
        runs = pictures(v["frames"], f) if v["frames"] else None
        if runs:
            verdict = "REPLACE"
            why.append(("pictures", "different at " + ", ".join(f"{clock(a)}-{clock(b)}" for a, b in runs)))
        elif runs is None:
            verdict = "REVIEW" if built > v["uploaded"] else "UNCHECKED"
            why.append(("pictures not compared", f"built {day(built)}, uploaded {day(v['uploaded'])}"))
    small = []
    if v["title"] != r["title"]:
        small.append(("title", f"on YouTube: {v['title']}\nshould be:  {r['title']}"))
    if plain(v["description"]) != plain(r["description"]):
        small.append(("description", text_changes(v["description"], r["description"])))
    missing = [t for t in r["tags"] if t.lower() not in {x.lower() for x in v["tags"]}]
    if missing:  # tags the channel owner added are fine
        small.append(("tags", "missing " + ", ".join(missing)))
    if not v["captions"]:
        small.append(("captions", f"only YouTube's automatic ones; upload {r['captions']}"))
    diff = thumb_diff(v["id"], r["dir"] / r["thumbnail"])
    if diff is None:
        small.append(("thumbnail not compared", ""))
    elif diff > THUMB_LIMIT:
        small.append(("thumbnail", f"another picture; set {r['thumbnail']}"))
    # The channel names its lists "OWASP HACTU8 | Story Mode: <name>", and keeps a list's parts ("Lamb gets hands,
    # part 2: ...") together in one.
    want = loose(re.sub(r"\(.*?\)", "", r["playlist"].split(":", 1)[-1]))
    other = MODES["direct" if r["track"] == "story" else "story"]  # both modes have a "Hybrid attacks" list
    fit = [t for t in lists if other not in t and (want + " ").startswith(loose(t.split(":", 1)[-1]) + " ")]
    if not any(v["id"] in lists[t] for t in fit):
        now = [t for t, ids in lists.items() if v["id"] in ids]
        small.append(("playlist", f"should be in \"{r['playlist']}\"; now in " + (", ".join(f'"{t}"' for t in now) or "none")))
    return (verdict if verdict != "OK" or not small else "DETAILS"), why + small


def clock(s: float) -> str:
    return f"{int(round(s)) // 60}:{int(round(s)) % 60:02d}"


def day(d: dt.datetime) -> str:
    return d.astimezone().strftime("%Y-%m-%d %H:%M")


# ---------- the tracker ----------

def build_id(p: Path) -> str:
    """A fingerprint of the file. Dates will not do: Excel rewrites them, and copying a file can change them."""
    h = hashlib.sha256()
    with p.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return "b-" + h.hexdigest()[:10]  # the prefix stops a spreadsheet reading it as a number


def next_step(r: dict) -> str:
    """Who has to do what now. A video is reviewed before it is uploaded."""
    review, upload = r["review"].strip().lower(), r["upload"].strip().lower()
    if r["verdict"] == "REMOVED":
        return "none: no longer in the upload lists"
    if review == "needs changes":
        return "rebuild: the reviewer asked for changes"
    if review != "reviewed":
        return "reviewer: review"
    if r["verdict"] == "NOT PUBLIC":
        return "make public when agreed" if upload == "uploaded" else "uploader: upload"
    return {"OK": "done", "REPLACE": "uploader: upload the new file", "DETAILS": "uploader: fix details"}.get(
        r["verdict"], "compare by eye, or check again")


def read_tracker(path: Path) -> tuple[list[str], list[dict]]:
    """The tracker's columns and rows. Anything unexpected stops the check, so nobody's notes are written over."""
    if not path.exists():
        return CHECK_COLS + PEOPLE_COLS, []
    try:
        with path.open(encoding="utf-8-sig", newline="") as fh:
            rd = csv.DictReader(fh, restval="")
            rows, cols = list(rd), list(rd.fieldnames or [])
    except UnicodeDecodeError:
        raise CheckFailed(f"{path} is not UTF-8: save it again as \"CSV UTF-8\"") from None
    gone = [c for c in CHECK_COLS + PEOPLE_COLS if c not in cols]
    if gone or len(set(cols)) < len(cols):
        raise CheckFailed(f"{path} has missing or repeated columns ({', '.join(gone) or 'repeated'}): put its first row right")
    if any(None in r for r in rows):
        raise CheckFailed(f"{path} has a row with more cells than columns: give the extra cells a column name")
    for r in rows:  # the versions' names until 2026-12-30
        r["version"] = {"Whimsical": "Story Mode", "No fluff": "Lab Mode"}.get(r["version"], r["version"])
    twice = [k for k, n in Counter((r["version"], r["file"]) for r in rows).items() if n > 1]
    if twice:
        raise CheckFailed(f"{path} has more than one row for {twice[0][1]} ({twice[0][0]}): keep one")
    return cols, rows


def merge(old: list[dict], new: list[dict], full: bool) -> list[dict]:
    """The old rows, in their order, with the check's columns refreshed, then rows for new videos.

    After a full check, a video no longer in the upload lists keeps its row, with the verdict REMOVED."""
    fresh = {(r["version"], r["file"]): r for r in new}
    out = []
    for was in old:
        now = fresh.pop((was["version"], was["file"]), None)
        if now is None:
            out.append({**was, "verdict": "REMOVED"} if full else was)
            continue
        row = {**was, **now, "youtube": now["youtube"] or was["youtube"], "uploaded": now["uploaded"] or was["uploaded"]}
        if was["build_id"] != row["build_id"]:
            for col, done, again in (("review", "reviewed", "review again"), ("upload", "uploaded", "upload again")):
                if was[col].strip().lower() == done:
                    row[col] = again
        out.append(row)
    out += [{**dict.fromkeys(PEOPLE_COLS, ""), "review": "to review", "upload": "to upload", **r} for r in fresh.values()]
    return [{**r, "next_step": next_step(r)} for r in out]


def write_tracker(path: Path, new: list[dict], full: bool) -> list[dict]:
    cols, old = read_tracker(path)  # read again now: the check takes minutes, and someone may have saved it since
    rows = merge(old, new, full)
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, cols, restval="")
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, path)
    return rows


# ---------- the check ----------

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--folder", type=Path, default=FOLDER, help="the hand-over folder, with Whimsical/ and No fluff/")
    ap.add_argument("--track", choices=[*TRACKS, "both"], default="both")
    ap.add_argument("--only", action="append", default=[], metavar="NAME", help="only file names that start with this")
    ap.add_argument("--details", action="store_true", help="print every difference in words")
    ap.add_argument("--csv", type=Path, help="also write the result to this file")
    ap.add_argument("--tracker", type=Path, help=f"the shared tracker (default: {TRACKER} in the hand-over folder)")
    ap.add_argument("--pace", type=float, default=0.5, help="seconds between videos (default 0.5)")
    a = ap.parse_args()
    if not shutil.which("ffprobe") or not shutil.which("ffmpeg"):
        raise CheckFailed("ffmpeg and ffprobe are needed to compare the videos (install ffmpeg)")
    mine = local(a.folder, list(TRACKS) if a.track == "both" else [a.track], a.only)
    if not mine:
        raise CheckFailed("No local video matches --only")
    tracker = a.tracker or a.folder / TRACKER
    read_tracker(tracker)  # a tracker that cannot be read should stop the check now, not at the end

    ids, said = playlist("UU" + CHANNEL[2:])  # YouTube's own list of a channel's public uploads
    if not ids or said is None or len(ids) != said:
        raise CheckFailed(f"Read {len(ids)} videos but YouTube says {said}: the list is incomplete, so nothing is reported")
    print(f"{len(ids)} public videos on the channel, {len(mine)} local. Reading each one...", file=sys.stderr)
    videos, unread = [], []
    for i in ids:
        v = details(i)
        videos.append(v) if v else unread.append(i)
        time.sleep(a.pace)
    lists: dict[str, set[str]] = {}
    for pid, title in playlists().items():
        got, count = playlist(pid)
        if count is not None and len(got) < count:
            print(f"Note: read {len(got)} of {count} videos in \"{title}\" (hidden or private ones are not shown).", file=sys.stderr)
        lists.setdefault(title, set()).update(got)

    print("Comparing the videos...", file=sys.stderr)
    used: set[str] = set()

    def check(r: dict) -> tuple:
        c = candidates(r, videos)
        used.update(v["id"] for v in c)
        if not c:  # with unread videos this one may be among them, so it is not known to be missing
            return (r, None, "UNCHECKED", [("not found", f"but {len(unread)} videos on the channel could not be read")]) \
                if unread else (r, None, "NOT PUBLIC", [])
        v = max(c, key=lambda x: x["uploaded"])
        verdict, why = compare(r, v, lists)
        old = [x for x in c if x is not v]
        if old:
            why.append(("older copy still public", ", ".join(f"youtu.be/{x['id']}" for x in old)))
            verdict = "DETAILS" if verdict == "OK" else verdict
        return r, v, verdict, why

    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(check, mine))

    count = Counter(x[2] for x in results)
    for verdict in ORDER:
        group = [x for x in results if x[2] == verdict]
        if not group:
            continue
        print(f"\n{verdict} ({len(group)})")
        for r, v, _, why in group:
            print(f"  {r['stem']}" + (f"   https://youtu.be/{v['id']}" if v else ""))
            if a.details:
                for kind, text in why:
                    print(f"      - {kind}: " + text.replace("\n", "\n          "))
            elif why:
                main_ones = [f"{k}: {t}" for k, t in why if k in ("length", "pictures", "pictures not compared")]
                also = [k for k, _ in why if k not in ("length", "pictures", "pictures not compared")]
                print("      " + "; ".join(main_ones + (["also " + ", ".join(also)] if also else [])))
    other = [v for v in videos if v["id"] not in used] if a.track == "both" and not a.only else []
    if other:
        print(f"\nON THE CHANNEL, NOT IN THE UPLOAD LISTS ({len(other)})")
        for v in other:
            print(f"  {v['title']}   https://youtu.be/{v['id']}")
    if unread:
        print("\nCOULD NOT BE READ: " + ", ".join(f"youtu.be/{i}" for i in unread))
    kinds = Counter(k for x in results for k, _ in x[3])
    if kinds:
        print(f"\nWhat differs, over the {sum(1 for x in results if x[1])} videos found: "
              + ", ".join(f"{k} {n}" for k, n in kinds.most_common()))
    print("\nTotal: " + ", ".join(f"{count[k]} {k}" for k in ORDER if count[k]))

    if a.track == "both" and not a.only:  # for the review page's YouTube tab; a script file, so it also loads from disk
        data = {"checked": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), "public": len(ids),
                "unread": len(unread), "other": [{"id": v["id"], "title": v["title"]} for v in other],
                "videos": {f"{r['track']}/{r['file']}": {
                    "flag": verdict, "why": why, **({"id": v["id"], "seconds": v["seconds"],
                    "uploaded": v["uploaded"].astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")} if v else {})}
                    for r, v, verdict, why in results}}
        tmp = a.folder / "youtube-check.js.tmp"
        tmp.write_text("window.HACTU8_YT=" + json.dumps(data) + ";\n", encoding="utf-8")
        os.replace(tmp, a.folder / "youtube-check.js")
        print(f"The review page's YouTube tab is updated ({a.folder / 'youtube-check.js'})")

    now = day(dt.datetime.now(dt.timezone.utc))
    rows = write_tracker(tracker, [{
        "verdict": verdict, "version": MODES[r["track"]], "file": r["file"],
        "youtube": f"https://youtu.be/{v['id']}" if v else "", "uploaded": day(v["uploaded"]) if v else "",
        "reasons": "\n".join(f"{k}: {t}" for k, t in why),
        "built": day(dt.datetime.fromtimestamp((r["dir"] / r["file"]).stat().st_mtime, dt.timezone.utc)),
        "build_id": build_id(r["dir"] / r["file"]), "last_checked": now} for r, v, verdict, why in results],
        full=a.track == "both" and not a.only)
    print(f"The tracker is refreshed ({tracker}). Next steps: "
          + "; ".join(f"{k} ({n})" for k, n in Counter(x["next_step"] for x in rows).most_common()))

    if a.csv:
        with a.csv.open("w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["verdict", "version", "file", "youtube", "uploaded", "reasons"])
            for r, v, verdict, why in results:
                w.writerow([verdict, MODES[r["track"]], r["file"], f"https://youtu.be/{v['id']}" if v else "",
                            day(v["uploaded"]) if v else "", "\n".join(f"{k}: {t}" for k, t in why)])
        print(f"Written to {a.csv}")
    return 2 if unread or count["UNCHECKED"] else 1 if count["OK"] < len(results) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (CheckFailed, OSError) as e:
        print(f"The check failed: {e}", file=sys.stderr)
        sys.exit(2)
