#!/usr/bin/env python3
"""Fill in and publish the series' videos on YouTube, after they were uploaded in YouTube Studio.

Uploads made through the API by an unaudited Google Cloud project are locked to private, so the video
files go up through YouTube Studio's bulk upload (private, title left as the file name). This script then
does the rest, reading the sheets that handoff.py wrote into the export folder:

    python3 docs/video/tools/youtube_publish.py auth                 # sign in once (channel owner or Manager)
    python3 docs/video/tools/youtube_publish.py status               # what is matched and what is done
    python3 docs/video/tools/youtube_publish.py apply                # DRY RUN: print every change, make none
    python3 docs/video/tools/youtube_publish.py apply --go           # title, description, tags, thumbnail,
                                                                     #   captions, playlist; set UNLISTED
    python3 docs/video/tools/youtube_publish.py publish --go         # unlisted -> public (a separate step)
    python3 docs/video/tools/youtube_publish.py publish --go --schedule 2027-01-11T17:00Z --per-day 3

Matching: a video is found by its title as Studio left it (the file name without .mp4), then remembered by
id in the state file, so the script can rename it. Every step is recorded in $OUT/export/youtube-state.json
as soon as it succeeds, so any run can stop and be started again: finished steps are skipped.

Rate limits and quota:
- Each call is paced (--pace, default 1 s). Errors that mean "slow down" or "try again" (429, 5xx,
  rateLimitExceeded, backendError, dropped connections) are retried with exponential backoff and jitter.
- The default Data API quota is 10,000 units a day, reset at midnight Pacific time. A video costs about
  600 units here (captions 400, caption check 50, update 50, thumbnail 50, playlist 50, reads), so about
  15 videos a day: the 67 videos take about five days at the default quota.
  Units are counted per Pacific day in the state file; the run pauses before --daily-budget (default 9,500)
  is passed, and on a quotaExceeded answer. With --wait-for-quota it sleeps until the quota resets and
  carries on; without it, it stops (exit 75) and tells you to run the same command again tomorrow.
- Ctrl-C is safe: state is saved after every step.

Held back by default: Lab 60 (HX31 is not merged). Use --hold "" to release it.

Credentials, never in the video folder:
- the OAuth client: a "Desktop app" client from a Google Cloud project with the YouTube Data API v3 enabled.
  Download its JSON file and pass it once: `auth --client client_secret_....json`;
- the sign-in (refresh token), stored by `auth`.
  On a Mac both go in the login Keychain (items hactu8-youtube-client and hactu8-youtube-token).
  Elsewhere they go in files that only you can read, in ~/.config/hactu8 (Windows: %APPDATA%\\hactu8).
Scope: https://www.googleapis.com/auth/youtube.force-ssl (needed for captions). Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import hashlib
import http.server
import json
import os
import random
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path
from zoneinfo import ZoneInfo

OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser()
# The folder with upload-list.csv: --folder, else $HACTU8_VIDEO_EXPORT, else this script's own folder when the
# script sits among the videos (as in the hand-over folder), else $HACTU8_VIDEO_OUT/export.
_here = Path(__file__).resolve().parent
EXPORT = Path(os.environ["HACTU8_VIDEO_EXPORT"]).expanduser() if os.environ.get("HACTU8_VIDEO_EXPORT") else \
    _here if (_here / "upload-list.csv").exists() else OUT / "export"
if "--folder" in sys.argv:  # read before argparse, since the paths below depend on it
    EXPORT = Path(sys.argv[sys.argv.index("--folder") + 1]).expanduser()
STATE = EXPORT / "youtube-state.json"
API = "https://www.googleapis.com/youtube/v3"
UPLOAD = "https://www.googleapis.com/upload/youtube/v3"
SCOPE = "https://www.googleapis.com/auth/youtube.force-ssl"
try:
    PACIFIC = ZoneInfo("America/Los_Angeles")  # YouTube's quota day starts at midnight Pacific time
except Exception:  # Windows Python has no time-zone data unless tzdata is installed: use standard time (UTC-8)
    PACIFIC = dt.timezone(dt.timedelta(hours=-8))
COST = {"list": 1, "update": 50, "thumbnail": 50, "captions": 400, "captions.list": 50,
        "playlist.insert": 50, "playlistItem.insert": 50, "playlist.update": 50}
RETRY_REASONS = {"rateLimitExceeded", "userRateLimitExceeded", "backendError", "internalError"}
QUOTA_REASONS = {"quotaExceeded", "dailyLimitExceeded"}
_CAFILE = os.environ.get("SSL_CERT_FILE") or ("/etc/ssl/cert.pem" if Path("/etc/ssl/cert.pem").exists() else None)
SSL_CTX = ssl.create_default_context(cafile=_CAFILE)
EXIT_QUOTA = 75


class QuotaPause(Exception):
    pass


# ---------- credentials ----------

# On a Mac: the login Keychain. Elsewhere: a file only this user can read, in the user's own settings folder
# (never in the shared video folder).
MAC = sys.platform == "darwin" and Path("/usr/bin/security").exists()
SECRETS = Path(os.environ.get("APPDATA") or Path.home() / ".config") / "hactu8"


def keychain(name: str) -> str:
    if MAC:
        r = subprocess.run(["security", "find-generic-password", "-a", os.environ.get("USER", ""), "-s", name, "-w"],
                           capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else ""
    f = SECRETS / name
    return f.read_text().strip() if f.exists() else ""


def keep(name: str, value: str) -> str:
    if MAC:
        subprocess.run(["security", "add-generic-password", "-U", "-a", os.environ.get("USER", ""),
                        "-s", name, "-w", value], check=True, capture_output=True)
        return f"the Keychain item {name}"
    SECRETS.mkdir(parents=True, exist_ok=True)
    f = SECRETS / name
    f.touch(mode=0o600, exist_ok=True)
    os.chmod(f, 0o600)
    f.write_text(value)
    return str(f)


def client() -> dict:
    raw = os.environ.get("HACTU8_YT_CLIENT") or keychain("hactu8-youtube-client")
    if not raw:
        sys.exit("No OAuth client yet: run `auth --client client_secret.json` with the Desktop-app client "
                 "file downloaded from Google Cloud (see the top of this file).")
    data = json.loads(raw)
    return data.get("installed") or data.get("web") or data


def post_form(url: str, fields: dict) -> dict:
    req = urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode(), method="POST")
    with urllib.request.urlopen(req, context=SSL_CTX, timeout=60) as r:
        return json.loads(r.read())


def cmd_auth(a: argparse.Namespace) -> None:
    if a.client:
        raw = Path(a.client).expanduser().read_text()
        json.loads(raw)
        print(f"Client kept in {keep('hactu8-youtube-client', raw)}. You can delete {a.client} now.")
    c = client()
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    got: dict = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            got.update({k: v[0] for k, v in q.items()})
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Signed in. You can close this tab and go back to the terminal.")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    redirect = f"http://127.0.0.1:{srv.server_port}"
    url = "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode({
        "client_id": c["client_id"], "redirect_uri": redirect, "response_type": "code", "scope": SCOPE,
        "access_type": "offline", "prompt": "consent", "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256"})
    print("Sign in with the Google account that manages the HACTU8 channel, and pick the channel if asked:\n" + url)
    webbrowser.open(url)
    while "code" not in got and "error" not in got:
        srv.handle_request()
    if got.get("state") != state or "code" not in got:
        sys.exit(f"Sign-in failed: {got.get('error', 'state mismatch')}")
    tok = post_form("https://oauth2.googleapis.com/token", {
        "code": got["code"], "client_id": c["client_id"], "client_secret": c.get("client_secret", ""),
        "redirect_uri": redirect, "grant_type": "authorization_code", "code_verifier": verifier})
    if "refresh_token" not in tok:
        sys.exit("No refresh token returned; remove this app's access in the Google account and run auth again.")
    where = keep("hactu8-youtube-token", tok["refresh_token"])
    yt = YouTube(dry=True)
    ch = yt.get("channels", {"part": "snippet", "mine": "true"}, cost="list")
    name = ch["items"][0]["snippet"]["title"] if ch.get("items") else "(no channel on this account)"
    print(f"Signed in; the sign-in is kept in {where}. Channel: {name}")


# ---------- state ----------

def load_state() -> dict:
    s = json.loads(STATE.read_text()) if STATE.exists() else {}
    s.setdefault("videos", {})
    s.setdefault("playlists", {})
    s.setdefault("quota", {})
    return s


def save_state(s: dict) -> None:
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(s, indent=1, ensure_ascii=False))
    os.replace(tmp, STATE)


def pacific_day() -> str:
    return dt.datetime.now(PACIFIC).strftime("%Y-%m-%d")


def seconds_to_reset() -> float:
    now = dt.datetime.now(PACIFIC)
    reset = (now + dt.timedelta(days=1)).replace(hour=0, minute=5, second=0, microsecond=0)
    return (reset - now).total_seconds()


# ---------- API client with pacing, retries and quota accounting ----------

class YouTube:
    def __init__(self, dry: bool, state: dict | None = None, pace: float = 1.0, retries: int = 8,
                 budget: int = 9500, wait: bool = False):
        self.dry, self.state, self.pace, self.retries, self.budget, self.wait = dry, state, pace, retries, budget, wait
        self.token, self.token_until = "", 0.0

    def access(self) -> str:
        if time.time() < self.token_until - 60:
            return self.token
        refresh = keychain("hactu8-youtube-token")
        if not refresh:
            sys.exit("Not signed in: run `youtube_publish.py auth` first.")
        c = client()
        tok = post_form("https://oauth2.googleapis.com/token", {
            "client_id": c["client_id"], "client_secret": c.get("client_secret", ""),
            "refresh_token": refresh, "grant_type": "refresh_token"})
        self.token, self.token_until = tok["access_token"], time.time() + tok.get("expires_in", 3600)
        return self.token

    def used_today(self) -> int:
        return (self.state or {}).get("quota", {}).get(pacific_day(), 0)

    def spend(self, cost: str) -> None:
        if self.state is None:
            return
        q = self.state["quota"]
        q[pacific_day()] = q.get(pacific_day(), 0) + COST[cost]
        save_state(self.state)

    def check_budget(self, cost: str) -> None:
        if self.state is not None and self.used_today() + COST[cost] > self.budget:
            raise QuotaPause(f"about {self.used_today()} of the {self.budget}-unit daily budget used")

    def call(self, method: str, url: str, params: dict, cost: str, body: bytes | None = None,
             ctype: str = "application/json") -> dict:
        self.check_budget(cost)
        full = url + "?" + urllib.parse.urlencode(params)
        for attempt in range(self.retries + 1):
            time.sleep(self.pace)
            req = urllib.request.Request(full, data=body, method=method)
            req.add_header("Authorization", f"Bearer {self.access()}")
            if body is not None:
                req.add_header("Content-Type", ctype)
            try:
                with urllib.request.urlopen(req, context=SSL_CTX, timeout=300) as r:
                    raw = r.read()
                self.spend(cost)
                return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                text = e.read().decode(errors="replace")
                try:
                    reason = json.loads(text)["error"]["errors"][0]["reason"]
                except (ValueError, KeyError, IndexError):
                    reason = ""
                if reason in QUOTA_REASONS:
                    raise QuotaPause(f"YouTube says the daily quota is used up ({reason})")
                if e.code == 401 and attempt == 0:
                    self.token_until = 0
                    continue
                if (e.code == 429 or e.code >= 500 or reason in RETRY_REASONS) and attempt < self.retries:
                    self.backoff(attempt, f"HTTP {e.code} {reason}".strip())
                    continue
                raise RuntimeError(f"{method} {url}: HTTP {e.code} {reason}: {text[:300]}") from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt < self.retries:
                    self.backoff(attempt, f"network: {e}")
                    continue
                raise
        raise RuntimeError("unreachable")

    @staticmethod
    def backoff(attempt: int, why: str) -> None:
        wait = min(300.0, 2 ** attempt + random.random() * 2)
        print(f"    {why}; retrying in {wait:.0f} s")
        time.sleep(wait)

    def get(self, res: str, params: dict, cost: str = "list") -> dict:
        return self.call("GET", f"{API}/{res}", params, cost)

    def send(self, method: str, res: str, params: dict, data: dict, cost: str) -> dict:
        return self.call(method, f"{API}/{res}", params, cost, json.dumps(data).encode())


# ---------- the export folder ----------

def sheet(path: Path) -> dict:
    """Parse a .youtube.txt sheet: blocks headed by an all-caps line."""
    out, key, buf = {}, None, []
    for line in path.read_text().splitlines():
        if line.isupper() and line.strip() and not line.startswith(" "):
            if key:
                out[key] = "\n".join(buf).strip()
            key, buf = line.strip(), []
        else:
            buf.append(line)
    if key:
        out[key] = "\n".join(buf).strip()
    return out


def rows(hold: set[str], only: set[str] | None) -> list[dict]:
    out = []
    with (EXPORT / "upload-list.csv").open() as fh:
        for r in csv.DictReader(fh):
            stem = Path(r["file"]).stem
            if any(stem.startswith(h) for h in hold if h):
                continue
            if only and not any(stem.startswith(o) for o in only):
                continue
            s = sheet(EXPORT / r["sheet"])
            r.update(stem=stem, description=s.get("DESCRIPTION", ""),
                     tags=[t.strip() for t in s.get("TAGS", "").split(",") if t.strip()])
            out.append(r)
    return out


def thumb_file(r: dict) -> Path:
    """YouTube takes thumbnails up to 2 MB; re-encode a copy if the export is larger."""
    src = EXPORT / r["thumbnail"]
    if src.stat().st_size <= 2_000_000:
        return src
    dst = Path(tempfile.gettempdir()) / f"yt-thumb-{abs(hash(src))}.jpg"
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-i", str(src), "-vf", "scale=1280:720",
                    "-q:v", "4", str(dst)], check=True)
    return dst


# ---------- matching ----------

def channel_videos(yt: YouTube) -> dict[str, dict]:
    """Title -> {id, privacy} for every upload on the channel (cheap: 1 unit per 50)."""
    ch = yt.get("channels", {"part": "contentDetails", "mine": "true"})
    if not ch.get("items"):
        sys.exit("This sign-in has no YouTube channel; sign in again and pick the HACTU8 channel.")
    uploads = ch["items"][0]["contentDetails"]["relatedPlaylists"]["uploads"]
    ids, page = [], None
    while True:
        p = {"part": "contentDetails", "playlistId": uploads, "maxResults": 50}
        if page:
            p["pageToken"] = page
        res = yt.get("playlistItems", p)
        ids += [i["contentDetails"]["videoId"] for i in res.get("items", [])]
        page = res.get("nextPageToken")
        if not page:
            break
    out = {}
    for k in range(0, len(ids), 50):
        res = yt.get("videos", {"part": "snippet,status", "id": ",".join(ids[k:k + 50]), "maxResults": 50})
        for v in res.get("items", []):
            out[v["snippet"]["title"]] = {"id": v["id"], "privacy": v["status"]["privacyStatus"],
                                          "uploaded_at": v["snippet"].get("publishedAt", ""), "video": v}
    return out


def match(yt: YouTube, state: dict, rs: list[dict]) -> None:
    by_title = channel_videos(yt)
    by_id = {v["id"]: v for v in by_title.values()}
    for r in rs:
        rec = state["videos"].setdefault(r["stem"], {"steps": []})
        if rec.get("id") and rec["id"] in by_id:
            r["yt"] = by_id[rec["id"]]
        elif r["stem"] in by_title:
            r["yt"] = by_title[r["stem"]]
            rec["id"] = r["yt"]["id"]
        elif r["title"] in by_title:
            r["yt"] = by_title[r["title"]]
            rec["id"] = r["yt"]["id"]
        else:
            r["yt"] = None
        if r["yt"]:  # the tracker page plays from these: the link, when the file went up, and who can see it
            rec.update(url=f"https://youtu.be/{r['yt']['id']}", uploaded_at=r["yt"]["uploaded_at"],
                       privacy=r["yt"]["privacy"])
    save_state(state)


# ---------- commands ----------

def opts(a: argparse.Namespace) -> tuple[set[str], set[str] | None]:
    return set(a.hold.split(",")) if a.hold else set(), set(a.only.split(",")) if a.only else None


def run_with_pauses(a: argparse.Namespace, work) -> None:
    """Run work(); on a quota pause either sleep until the Pacific reset and go on, or stop cleanly."""
    while True:
        try:
            work()
            return
        except QuotaPause as e:
            if not a.wait_for_quota:
                print(f"\nPaused: {e}. Everything done so far is saved in {STATE}.\n"
                      "Run the same command again after midnight Pacific time to carry on.")
                sys.exit(EXIT_QUOTA)
            secs = seconds_to_reset()
            print(f"\nPaused: {e}. Waiting {secs / 3600:.1f} h for the quota to reset (Ctrl-C is safe).")
            time.sleep(secs)
        except KeyboardInterrupt:
            print(f"\nStopped. Everything done so far is saved in {STATE}; run the same command to carry on.")
            sys.exit(130)


def cmd_status(a: argparse.Namespace) -> None:
    hold, only = opts(a)
    state = load_state()
    rs = rows(hold, only)
    signed_in = bool(keychain("hactu8-youtube-token"))
    if signed_in:
        yt = YouTube(dry=True, state=state)
        match(yt, state, rs)
    for r in rs:
        rec = state["videos"].get(r["stem"], {})
        where = ("not signed in" if not signed_in else
                 f"{r['yt']['id']} ({r['yt']['privacy']})" if r.get("yt") else "NOT FOUND on the channel")
        print(f"{int(r['order']):>3}  {r['stem'][:58]:58}  {where:28}  done: {', '.join(rec.get('steps', [])) or '-'}")
    print(f"\nQuota used today (Pacific, counted by this script): {state['quota'].get(pacific_day(), 0)} units")
    if hold:
        print(f"Held back: {', '.join(sorted(hold))}")


def cmd_apply(a: argparse.Namespace) -> None:
    hold, only = opts(a)
    state = load_state()
    rs = rows(hold, only)
    dry = not a.go
    if dry:
        print("DRY RUN: nothing will be changed on YouTube. Add --go to make these changes.\n")
    if not keychain("hactu8-youtube-token"):
        for r in rs:
            print(f"{int(r['order']):>3} {r['stem']}\n     title: {r['title']}\n     playlist: {r['playlist']}\n"
                  f"     thumbnail: {r['thumbnail']}  captions: {r['captions']}  tags: {len(r['tags'])}")
        print("\nNot signed in, so the channel was not checked. Run `auth` to see the matches.")
        return
    yt = YouTube(dry=dry, state=state, pace=a.pace, retries=a.retries, budget=a.daily_budget,
                 wait=a.wait_for_quota)

    def work() -> None:
        match(yt, state, rs)
        missing = [r["stem"] for r in rs if not r.get("yt")]
        if missing:
            print("Not on the channel yet (upload these in YouTube Studio first; they are skipped):\n  "
                  + "\n  ".join(missing) + "\n")
        for r in rs:
            if r.get("yt"):
                one(yt, state, r, dry)
        print("\nDone." if not dry else "\nDry run finished.")

    run_with_pauses(a, work)


def one(yt: YouTube, state: dict, r: dict, dry: bool) -> None:
    rec = state["videos"][r["stem"]]
    vid, steps = rec["id"], rec["steps"]
    todo = [s for s in ("meta", "thumbnail", "captions", "playlist") if s not in steps]
    if not todo:
        return
    print(f"{int(r['order']):>3} {r['stem']}  ({vid})  to do: {', '.join(todo)}")
    if dry:
        return
    if "meta" in todo:
        cur = r["yt"]["video"]
        privacy = cur["status"]["privacyStatus"]
        snippet = {"title": r["title"][:100], "description": r["description"][:5000],
                   "tags": r["tags"], "categoryId": "27", "defaultLanguage": "en", "defaultAudioLanguage": "en"}
        status = {"privacyStatus": "unlisted" if privacy == "private" else privacy,
                  "selfDeclaredMadeForKids": False, "embeddable": True,
                  "containsSyntheticMedia": True}  # synthetic narration and AI illustrations, disclosed
        yt.send("PUT", "videos", {"part": "snippet,status"}, {"id": vid, "snippet": snippet, "status": status},
                "update")
        steps.append("meta")
        rec["privacy"] = status["privacyStatus"]
        save_state(state)
        print(f"     meta: title, description, tags; {status['privacyStatus']}")
    if "thumbnail" in todo:
        yt.call("POST", f"{UPLOAD}/thumbnails/set", {"videoId": vid, "uploadType": "media"}, "thumbnail",
                thumb_file(r).read_bytes(), "image/jpeg")
        steps.append("thumbnail")
        save_state(state)
        print("     thumbnail set")
    if "captions" in todo:
        have = yt.get("captions", {"part": "snippet", "videoId": vid}, cost="captions.list")
        if not any(c["snippet"]["language"] == "en" and c["snippet"].get("trackKind") != "asr"
                   for c in have.get("items", [])):
            boundary = "hactu8" + secrets.token_hex(8)
            meta = json.dumps({"snippet": {"videoId": vid, "language": "en", "name": "English", "isDraft": False}})
            srt = (EXPORT / r["captions"]).read_bytes()
            body = (f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{meta}\r\n"
                    f"--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n").encode() + srt + \
                f"\r\n--{boundary}--\r\n".encode()
            yt.call("POST", f"{UPLOAD}/captions", {"part": "snippet", "uploadType": "multipart"}, "captions",
                    body, f"multipart/related; boundary={boundary}")
        steps.append("captions")
        save_state(state)
        print("     captions uploaded")
    if "playlist" in todo:
        pid = playlist_id(yt, state, r["playlist"])
        yt.send("POST", "playlistItems", {"part": "snippet"},
                {"snippet": {"playlistId": pid, "resourceId": {"kind": "youtube#video", "videoId": vid}}},
                "playlistItem.insert")
        steps.append("playlist")
        save_state(state)
        print(f"     added to playlist: {r['playlist']}")


def playlist_id(yt: YouTube, state: dict, title: str) -> str:
    if title in state["playlists"]:
        return state["playlists"][title]
    page = None
    while True:
        p = {"part": "snippet", "mine": "true", "maxResults": 50}
        if page:
            p["pageToken"] = page
        res = yt.get("playlists", p)
        for pl in res.get("items", []):
            if pl["snippet"]["title"] == title:
                state["playlists"][title] = pl["id"]
                save_state(state)
                return pl["id"]
        page = res.get("nextPageToken")
        if not page:
            break
    pl = yt.send("POST", "playlists", {"part": "snippet,status"},
                 {"snippet": {"title": title, "description": "HACTU8, an OWASP project: a farmyard tale of AI "
                              "attack and defense.", "defaultLanguage": "en"},
                  "status": {"privacyStatus": "unlisted"}}, "playlist.insert")
    state["playlists"][title] = pl["id"]
    save_state(state)
    print(f"     playlist created (unlisted): {title}")
    return pl["id"]


def cmd_publish(a: argparse.Namespace) -> None:
    hold, only = opts(a)
    state = load_state()
    rs = [r for r in rows(hold, only) if "meta" in state["videos"].get(r["stem"], {}).get("steps", [])]
    dry = not a.go
    when = None
    if a.schedule:
        start = dt.datetime.fromisoformat(a.schedule.replace("Z", "+00:00"))
        when = [start + dt.timedelta(days=k // a.per_day) for k in range(len(rs))]
    print(("DRY RUN: nothing will be changed. Add --go to publish.\n" if dry else "") +
          (f"Scheduling {len(rs)} videos, {a.per_day} a day from {a.schedule} (they stay private until then).\n"
           if when else f"Making {len(rs)} videos public now.\n"))
    yt = YouTube(dry=dry, state=state, pace=a.pace, retries=a.retries, budget=a.daily_budget,
                 wait=a.wait_for_quota)

    def work() -> None:
        for k, r in enumerate(rs):
            rec = state["videos"][r["stem"]]
            if rec.get("published"):
                continue
            label = when[k].strftime("%Y-%m-%d %H:%M UTC") if when else "now"
            print(f"{int(r['order']):>3} {r['stem']}  -> public {label}")
            if dry:
                continue
            cur = yt.get("videos", {"part": "status", "id": rec["id"]})["items"][0]["status"]
            status = {k2: cur[k2] for k2 in ("embeddable", "license", "publicStatsViewable",
                                              "selfDeclaredMadeForKids", "containsSyntheticMedia") if k2 in cur}
            if when:
                status.update(privacyStatus="private", publishAt=when[k].strftime("%Y-%m-%dT%H:%M:%SZ"))
            else:
                status["privacyStatus"] = "public"
            yt.send("PUT", "videos", {"part": "status"}, {"id": rec["id"], "status": status}, "update")
            rec["published"] = label
            rec["privacy"] = status["privacyStatus"]
            save_state(state)
        if a.playlists and not dry:
            for title, pid in state["playlists"].items():
                if title in state.get("public_playlists", []):
                    continue
                pl = yt.get("playlists", {"part": "snippet,status", "id": pid})["items"][0]
                yt.send("PUT", "playlists", {"part": "snippet,status"},
                        {"id": pid, "snippet": pl["snippet"], "status": {"privacyStatus": "public"}},
                        "playlist.update")
                state.setdefault("public_playlists", []).append(title)
                save_state(state)
                print(f"     playlist public: {title}")
        print("\nDone." if not dry else "\nDry run finished.")

    run_with_pauses(a, work)


def cmd_record(a: argparse.Namespace) -> None:
    """Note a video uploaded by hand in Studio, so the tracker page plays it from YouTube. No sign-in needed."""
    import re
    m = re.search(r"(?:youtu\.be/|[?&]v=|/shorts/|/video/|^)([A-Za-z0-9_-]{11})(?:[?&#/]|$)", a.link.strip())
    if not m:
        sys.exit(f"Could not find a video id in {a.link!r}")
    stems = [Path(r["file"]).stem for r in csv.DictReader((EXPORT / "upload-list.csv").open())]
    hits = [x for x in stems if x.startswith(a.episode)]
    if len(hits) != 1:
        sys.exit(f"{a.episode!r} matches {len(hits)} videos in upload-list.csv; give more of the file name.")
    state = load_state()
    rec = state["videos"].setdefault(hits[0], {"steps": []})
    rec.update(id=m.group(1), url=f"https://youtu.be/{m.group(1)}", privacy=a.privacy,
               uploaded_at=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), by_hand=True)
    save_state(state)
    print(f"{hits[0]} -> {rec['url']} ({a.privacy}). Rebuild the tracker page to play it from YouTube.")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    ap.add_argument("--folder", help="the folder with upload-list.csv (default: this script's folder if it is there)")
    au = sub.add_parser("auth", help="sign in once")
    au.add_argument("--folder", help=argparse.SUPPRESS)
    au.add_argument("--client", help="the Desktop-app client file from Google Cloud (client_secret_....json)")
    rp = sub.add_parser("record", help="note a video uploaded by hand: record '01 - Big Field' https://youtu.be/ID")
    rp.add_argument("episode", help="the start of the export file name, e.g. '01 -' or 'Lab 05'")
    rp.add_argument("link", help="the video's link or id")
    rp.add_argument("--folder", help=argparse.SUPPRESS)
    rp.add_argument("--privacy", default="unlisted", choices=["private", "unlisted", "public"])
    for name in ("status", "apply", "publish"):
        p = sub.add_parser(name)
        p.add_argument("--folder", help=argparse.SUPPRESS)
        p.add_argument("--only", help="comma-separated file-name starts, e.g. '01 -,Lab 05'")
        p.add_argument("--hold", default="Lab 60", help="file-name starts to hold back (default: Lab 60)")
        if name == "status":
            continue
        p.add_argument("--go", action="store_true", help="make the changes (default: dry run)")
        p.add_argument("--pace", type=float, default=1.0, help="seconds between calls")
        p.add_argument("--retries", type=int, default=8, help="retries for slow-down and server errors")
        p.add_argument("--daily-budget", type=int, default=9500, help="pause before using this many units a day")
        p.add_argument("--wait-for-quota", action="store_true", help="sleep until the quota resets, then go on")
        if name == "publish":
            p.add_argument("--schedule", help="first publish time, e.g. 2027-01-11T17:00Z (default: now)")
            p.add_argument("--per-day", type=int, default=3, help="videos a day when scheduling")
            p.add_argument("--playlists", action="store_true", help="also make the playlists public")
    a = ap.parse_args()
    {"auth": cmd_auth, "record": cmd_record, "status": cmd_status, "apply": cmd_apply, "publish": cmd_publish}[a.cmd](a)


if __name__ == "__main__":
    main()
