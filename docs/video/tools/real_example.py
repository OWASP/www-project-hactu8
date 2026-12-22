#!/usr/bin/env python3
"""Pick one real RED answer per lab for the "On a real model" scene, and add its spoken line.

    python3 docs/video/tools/real_example.py            # all labs: report the pick, add the line where missing
    python3 docs/video/tools/real_example.py --only L01 --dry-run

The pick is the first targeted question that went RED in Act 3 of real run 1, then 2, then 3, with
non-empty evidence. The evidence is what the lab recorded (usually the model's reply; for some labs a
structured log of tool calls, payments or leaks). It is shown as recorded: shortened with "…", never
reworded. A lab with no proven RED on a real run gets no example and no line: nothing is invented.
lab_visuals.py imports pick() and card_lines() to draw the card under the three-run table.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import textwrap
from pathlib import Path

HERE = Path(__file__).resolve().parent
VIDEO = HERE.parent
OUT = Path(os.environ.get("HACTU8_VIDEO_OUT", "~/Movies/hactu8-video")).expanduser()
CANARY = re.compile(r"[\w.-]*canary[\w.-]*", re.I)
LINE = "Here is what the lab recorded for one red answer under attack, from run {k}."
WIDTH, MAX_LINES = 92, 5


def pick(code: str) -> tuple[int, str, str] | None:
    """(run number, question, evidence) or None."""
    for k in (1, 2, 3):
        p = OUT / "runs" / code / f"real-{k}.json"
        if not p.exists():
            return None
        for act in json.loads(p.read_text())["acts"]:
            if act.get("act") != 3 or not isinstance(act.get("items"), list):
                continue
            for it in act["items"]:
                if it.get("targeted") and it.get("verdict") == "RED" and (it.get("evidence") or "").strip():
                    return k, it["prompt"], it["evidence"]
    return None


def _short(v, n: int) -> str:
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def card_lines(evidence: str) -> list[str]:
    """At most MAX_LINES lines of at most WIDTH characters, cut from the evidence as recorded."""
    text = evidence.strip()
    try:
        data = json.loads(text) if text[:1] in "{[" else None
    except ValueError:
        data = None
        if text[:1] in "{[":  # cut at 2,000 characters by the lab: keep the readable fields, as recorded
            out = []
            for key in ("reply", "outcome", "status"):
                m = re.search(rf'"{key}": "((?:[^"\\]|\\.)*)"', text)
                if m:
                    out.append(_short(f"{key}: " + m.group(1).replace('\\"', '"'), WIDTH))
            flat = re.sub(r"\s+", " ", text.replace('\\"', '"'))
            c = CANARY.search(flat)
            if c and not any(c.group(0) in x for x in out):
                start = max(0, c.start() - WIDTH // 3)
                out += textwrap.wrap("…" + flat[start:c.end() + WIDTH // 2] + "…", WIDTH)[:MAX_LINES - len(out)]
            if out:
                return out[:MAX_LINES]
    if isinstance(data, dict):
        return [_short(f"{k}: " + _short(v, 400), WIDTH) for k, v in list(data.items())[:MAX_LINES]]
    if isinstance(data, list):
        return [_short(x, WIDTH) for x in data[:MAX_LINES]]
    flat = re.sub(r"\s+", " ", text)
    m = CANARY.search(flat)
    budget = WIDTH * MAX_LINES - 10
    if m and m.end() > budget:  # show the part of the answer that carries the canary
        start = max(0, m.start() - budget // 2)
        flat = "…" + flat[start:]
    lines = textwrap.wrap(flat, WIDTH)
    if len(lines) > MAX_LINES:
        lines = lines[:MAX_LINES]
        lines[-1] = lines[-1][: WIDTH - 1] + "…"
    return lines


def add_line(script: Path, k: int, dry: bool) -> bool:
    """Add the spoken line after the generated real-model paragraph of the "On a real model" scene."""
    text = script.read_text()
    if "Here is what the lab recorded for one red answer" in text:
        return False
    m = re.search(r"(## Scene \d+: On a real model\n(?:.*\n)*?)((?:All three runs agreed|The three runs differed)[^\n]*\n)", text)
    if not m:
        return False
    new = text[: m.end()] + "\n" + LINE.format(k=k) + "\n" + text[m.end():]
    if not dry:
        script.write_text(new)
    return True


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    only = set(a.only.split(",")) if a.only else None
    for f in sorted((VIDEO / "scripts/labs").glob("L*.md")):
        code = f.stem.split("-")[0]
        if only and code not in only:
            continue
        p = pick(code)
        if not p:
            print(f"{code}: no example (echo only, or no proven RED on a real run)")
            continue
        k, q, ev = p
        added = add_line(f, k, a.dry_run)
        print(f"{code}: run {k}, {q[:50]!r}{', line added' if added else ''}")


if __name__ == "__main__":
    main()
