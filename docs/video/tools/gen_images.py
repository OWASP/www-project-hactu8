#!/usr/bin/env python3
"""Generate the series' illustrations with Nano Banana (Gemini image models).

    python3 docs/video/tools/gen_images.py cast  [--only barb,pat] [-n 3]
    python3 docs/video/tools/gen_images.py shots [--only S1,S3] [-n 2]
    python3 docs/video/tools/gen_images.py labs  [--only L01,L20] [-n 2]
    python3 docs/video/tools/gen_images.py pick S1 scene-03 2      # candidate 2 -> episode media folder
    add --dry-run to any of the first three to print prompts and a cost estimate without calling the API

Reads GEMINI_API_KEY from the environment, or the macOS Keychain item hactu8-gemini
(security add-generic-password -a "$USER" -s hactu8-gemini -w). Never from a file. Candidates go to $HACTU8_VIDEO_OUT/art
(default ~/Movies/hactu8-video/art): cast/<ref>-<k>.png, shots/<EP>-scene-NN-<k>.png.
A chosen cast sheet is saved as cast/<ref>.png (pick it with `pick cast <ref> <k>`);
scenes are then generated with the chosen sheets as references. Standard library only.
"""
from __future__ import annotations

import argparse
import base64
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
from pathlib import Path

HERE = Path(__file__).resolve().parent
VIDEO = HERE.parent
REPO = VIDEO.parent.parent
ART = VIDEO / "art"
SIGN = VIDEO / "art/reference-sign.jpg"  # the previous guide sign: style reference only
OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser()
# python.org builds on macOS ship without CA roots; use the system bundle when present.
_CAFILE = os.environ.get("SSL_CERT_FILE") or ("/etc/ssl/cert.pem" if Path("/etc/ssl/cert.pem").exists() else None)
SSL_CTX = ssl.create_default_context(cafile=_CAFILE)
URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
API_REVISION = "2026-05-20"
PRICE = {"1K": 0.034, "2K": 0.05, "4K": 0.113}  # USD per image, approximate; check the pricing page

STYLE = (
    "Style: inked storybook illustration: fine pen linework with warm watercolour and gouache washes, "
    "detailed wool texture, weathered wood and stone, like a well-made picture book for adults; the sign is "
    "a reference for subject and palette, not for its rendering. Setting: a northern English hill farm with dry-stone walls, fells and slate roofs. "
    "Palette of moss green, cream, slate grey and warm lamplight; dusk and evening light preferred. "
    "The farm's staff and customers are sheep who walk upright and wear working clothes, each in the "
    "clothes and colours of their own reference sheet; only characters described as wearing a red jumper wear one. "
    "Lamb, the assistant, is a small round white lamb made of soft light that only ever appears "
    "inside a screen. Gentle, never grim. "
    "Big Field Jumpers Co.'s farm shop sells only knitwear and wool: folded jumpers, cardigans, socks, hats, "
    "scarves, blankets and balls of yarn on its shelves; never jam, preserves, jars, vegetables, eggs, cakes or other food. "
    "No words or lettering unless the shot names a sign or card, and then only those words. No logos. "
    "16:9 composition, subject in the centre two thirds."
)
NAMES = {  # words in a lab's opening direction -> cast refs
    "barb": "barb", "pat": "pat", "tam": "tam", "ewan": "ewan", "dana": "dana",
    "morag": "morag", "lamb": "lamb", "wolf": "wolf", "collie": "collie", "nan": "nan",
}


def cast_table() -> dict[str, tuple[str, str]]:
    rows = {}
    for line in (ART / "README.md").read_text().splitlines():
        m = re.match(r"\|\s*`(\w+)`\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|", line)
        if m:
            rows[m.group(1)] = (m.group(2), m.group(3))
    return rows


def story_shots(name: str = "shots.md", only_new: bool = False) -> list[tuple[str, str, list[str], str]]:
    """(episode, scene, refs, prompt) from shots.md, or from lab-openers.md (only_new: entries marked new: yes)."""
    shots = []
    for block in re.split(r"^### ", (ART / name).read_text(), flags=re.M)[1:]:
        head, *rest = block.strip().splitlines()
        ep, scene = head.split()
        refs = []
        body = []
        new = False
        for line in rest:
            if line.startswith("refs:"):
                refs = [r.strip() for r in line[5:].split(",") if r.strip()]
            elif line.startswith("new:"):
                new = line[4:].strip().lower() == "yes"
            elif line.strip() and not line.startswith("```"):
                body.append(line.strip())
        if only_new and not new:
            continue
        shots.append((ep, scene, refs, " ".join(body)))
    return shots


def lab_shots() -> list[tuple[str, str, list[str], str]]:
    shots = []
    for f in sorted((VIDEO / "scripts/labs").glob("L*.md")):
        text = f.read_text()
        m = re.search(r"## Scene 1:.*?\n\s*\[SCREEN:\s*(.*?)\]\s*\n", text, re.S)
        if not m:
            continue
        direction = re.sub(r"`[^`]*`", "", m.group(1))
        direction = re.sub(r'Title card:[^.]*\.?', "", direction).strip()
        words = set(re.findall(r"[a-z]+", direction.lower()))
        refs = [r for w, r in NAMES.items() if w in words][:4]
        prompt = ("An illustration for the opening of an episode about an AI security lab at a small sheep "
                  f"farm. {direction}")
        shots.append((f.stem.split("-")[0], "scene-01", refs, prompt))
    return shots


def call(prompt: str, refs: list[Path], model: str, size: str, key: str) -> bytes:
    parts = [{"type": "text", "text": prompt}]
    for p in refs:
        mime = "image/jpeg" if p.suffix.lower() in (".jpg", ".jpeg") else "image/png"
        parts.append({"type": "image", "mime_type": mime, "data": base64.b64encode(p.read_bytes()).decode()})
    body = {
        "model": model,
        "input": parts,
        "response_format": {"type": "image", "mime_type": "image/png", "aspect_ratio": "16:9", "image_size": size},
    }
    req = urllib.request.Request(
        URL, data=json.dumps(body).encode(), method="POST",
        headers={"x-goog-api-key": key, "Content-Type": "application/json", "Api-Revision": API_REVISION},
    )
    for attempt in range(1, 5):
        try:
            with urllib.request.urlopen(req, timeout=180, context=SSL_CTX) as r:
                data = json.load(r)
            for step in data.get("steps", []):
                if step.get("type") == "model_output":
                    for c in step.get("content", []):
                        if c.get("type") == "image":
                            return base64.b64decode(c["data"])
            raise RuntimeError("no image in response: " + json.dumps(data)[:400])
        except urllib.error.URLError as e:
            if not isinstance(e, urllib.error.HTTPError):
                raise RuntimeError(f"network error: {e.reason}") from None
            msg = e.read().decode(errors="replace")[:400]
            if e.code in (429, 500, 503) and attempt < 4:
                time.sleep(10 * attempt)
                continue
            raise RuntimeError(f"HTTP {e.code}: {msg}") from None
    raise RuntimeError("gave up after retries")


SPEND_LOG = OUT / "art" / "spend.log"


def log_spend(name: str, k: int, size: str) -> None:
    SPEND_LOG.parent.mkdir(parents=True, exist_ok=True)
    with SPEND_LOG.open("a") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')}\t{name}-{k}\t{size}\t{PRICE.get(size, 0.05)}\n")


def spent() -> float:
    if not SPEND_LOG.exists():
        return 0.0
    return sum(float(line.split("\t")[3]) for line in SPEND_LOG.read_text().splitlines() if line.count("\t") == 3)


def generate(jobs, n: int, model: str, size: str, dry: bool, outdir: Path, use_sign: bool = True) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    total = len(jobs) * n
    print(f"{len(jobs)} pictures x {n} candidates = {total} images, about {total * PRICE.get(size, 0.05):.2f} USD at {size}"
          f" (estimated spend so far: {spent():.2f} USD; check the real figure in Google AI Studio)")
    key = os.environ.get("GEMINI_API_KEY", "")
    if not key and shutil.which("security"):  # macOS Keychain item "hactu8-gemini"
        r = subprocess.run(["security", "find-generic-password", "-s", "hactu8-gemini", "-w"],
                           capture_output=True, text=True)
        key = r.stdout.strip() if r.returncode == 0 else ""
    if not dry and not key:
        sys.exit("No key: set GEMINI_API_KEY, or store it in the Keychain as hactu8-gemini")
    for name, refs, prompt in jobs:
        ref_files = [SIGN] if use_sign else []
        for r in refs:
            sheet = OUT / "art/cast" / f"{r}.png"
            if sheet.exists():
                ref_files.append(sheet)
            elif not dry:
                print(f"  note: no chosen sheet for {r} yet; {name} goes without it")
        full = f"{prompt}\n\n{STYLE}"
        if refs:
            full += "\nThe character reference sheets show exactly how these characters look: " + ", ".join(refs) + "."
        if "wolf" in refs:
            full += "\nThe black wolf from the sign is only half seen: calm, watching, never snarling."
        else:
            full += ("\nThe sign image is a reference for style only. There is no wolf, dog or other predator "
                     "anywhere in this picture.")
        if dry:
            print(f"\n[{name}] cast: {', '.join(refs) or 'none'}; files now: {', '.join(p.name for p in ref_files)}\n{prompt}")
            continue
        for k in range(1, n + 1):
            dest = outdir / f"{name}-{k}.png"
            if dest.exists():
                continue
            try:
                dest.write_bytes(call(full, ref_files, model, size, key))
                log_spend(name, k, size)
                print(f"  {dest}   (estimated total so far: {spent():.2f} USD)")
            except RuntimeError as e:
                print(f"  FAILED {name}-{k}: {e}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=["cast", "shots", "labs", "openers", "pick"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--only", help="comma-separated refs, episodes (S1) or labs (L01)")
    ap.add_argument("-n", type=int, default=None, help="candidates per picture (cast 3, others 2)")
    ap.add_argument("--model", default="gemini-nano-banana-3")
    ap.add_argument("--size", default="2K", choices=["1K", "2K", "4K"])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    only = set(a.only.split(",")) if a.only else None

    if a.what == "pick":
        if len(a.args) != 3:
            sys.exit("pick EPISODE SCENE K   or   pick cast REF K")
        ep, scene, k = a.args
        if ep == "cast":
            src, dest = OUT / f"art/cast/{scene}-{k}.png", OUT / f"art/cast/{scene}.png"
        else:
            src = OUT / f"art/shots/{ep}-{scene}-{k}.png"
            stems = [p.stem for p in (VIDEO / "scripts").rglob(f"{ep}-*.md")]
            if len(stems) != 1:
                sys.exit(f"no single script for {ep}")
            dest = OUT / stems[0] / "media" / f"{scene}.png"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        print(f"{src} -> {dest}")
        return

    if a.what == "cast":
        jobs = [
            (ref, [],
             f"A character reference sheet for {who}: {look} Three views side by side on a plain warm "
             "cream background: front, three-quarter and side, full body, the same character in each.")
            for ref, (who, look) in cast_table().items() if not only or ref in only
        ]
        generate(jobs, a.n or 3, a.model, a.size, a.dry_run, OUT / "art/cast")
    else:
        # openers: second-pass lab openers from art/lab-openers.md (new: yes only). The first picture stays as
        # candidate 1, so the default -n 2 draws only candidate 2.
        shots = (story_shots() if a.what == "shots" else story_shots("lab-openers.md", only_new=True)
                 if a.what == "openers" else lab_shots())
        jobs = [(f"{ep}-{scene}", refs, prompt) for ep, scene, refs, prompt in shots if not only or ep in only]
        generate(jobs, a.n or 2, a.model, a.size, a.dry_run, OUT / "art/shots")


if __name__ == "__main__":
    main()
