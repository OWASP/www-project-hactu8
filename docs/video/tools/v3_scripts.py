#!/usr/bin/env python3
"""Assemble the v3 lab scripts from the board narration.

    python3 docs/video/tools/v3_scripts.py [L01 L02 ...]

Story track: scripts/labs/<lab>.md (v2) plus two scenes, "The attack, step by step" after the scene that explains
the attack and "Where the defenses act" after the defense scene, written to scripts/v3/story/. The narration over the
boards is neutral, with one story bridge ("the adversary, in our story the Wolf").
Direct track: scripts/v3/direct/<lab>.md is written by hand with {{BOARD_ATTACK}} / {{BOARD_DEFENSE}} in those two
scenes; this fills them in place (and refills them if the narration changes).
Board narration and placement: diagrams/v3/<code>.json (attack_screen, attack, attack_story_first, defense_screen,
defense, scene_attack, scene_defense).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

VIDEO = Path(__file__).resolve().parent.parent
BOARDS = VIDEO / "diagrams" / "v3"
ATTACK, DEFENSE = "The attack, step by step", "Where the defenses act"


def scene_block(name: str, screen: str, paras: list[str]) -> str:
    return f"## Scene 0: {name}\n\n[SCREEN: {screen}]\n\n" + "\n\n".join(paras) + "\n"


def split(text: str) -> tuple[str, list[str]]:
    parts = re.split(r"(?m)^(?=## Scene \d+:)", text)
    return parts[0], parts[1:]


def renumber(head: str, scenes: list[str]) -> str:
    out = [re.sub(r"^## Scene \d+:", f"## Scene {i}:", s.rstrip() + "\n", count=1) for i, s in enumerate(scenes, 1)]
    return head.rstrip() + "\n\n" + "\n".join(out)


def heading(scene: str) -> str:
    return re.match(r"## Scene \d+:\s*(.+)", scene).group(1).strip()


def find(scenes: list[str], wanted: str, fallback: str) -> int:
    names = [heading(s) for s in scenes]
    for i, n in enumerate(names):
        if n == wanted:
            return i
    for i, n in enumerate(names):
        if n.lower().startswith(fallback):
            return i
    raise SystemExit(f"no scene {wanted!r} (or {fallback!r}...) in {names}")


def story(src: Path, b: dict) -> str:
    head, scenes = split(src.read_text())
    head = head.replace("Target:", "Version 3, story track. Target:", 1)
    a = find(scenes, b.get("scene_attack", ""), "act two")
    d = find(scenes, b.get("scene_defense", ""), "act four")
    if d < a:
        raise SystemExit(f"{src.name}: the defense scene comes before the attack scene")
    att = [b["attack_story_first"]] + b["attack"][1:]
    scenes.insert(d + 1, scene_block(DEFENSE, b["defense_screen"], b["defense"]))
    scenes.insert(a + 1, scene_block(ATTACK, b["attack_screen"], att))
    return renumber(head, scenes)


def direct(path: Path, b: dict) -> str:
    head, scenes = split(path.read_text())
    for i, s in enumerate(scenes):
        n = heading(s)
        if n == ATTACK:
            scenes[i] = re.sub(r"^## Scene \d+:", "## Scene 0:", scene_block(ATTACK, b["attack_screen"], b["attack"]))
        elif n == DEFENSE:
            scenes[i] = scene_block(DEFENSE, b["defense_screen"], b["defense"])
    text = renumber(head, scenes)
    if "{{BOARD_" in text or ATTACK not in text or DEFENSE not in text:
        raise SystemExit(f"{path.name}: the board scenes are missing")
    return text


def main(codes: list[str]) -> int:
    labs = sorted((VIDEO / "scripts" / "labs").glob("L*.md"))
    bad = 0
    for src in labs:
        code = src.name[:3]
        if codes and code not in codes:
            continue
        bj = BOARDS / f"{code}.json"
        if not bj.exists():
            print(f"{code}: no board narration yet")
            bad += 1
            continue
        b = json.loads(bj.read_text())
        out = VIDEO / "scripts" / "v3" / "story" / src.name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(story(src, b))
        dp = VIDEO / "scripts" / "v3" / "direct" / src.name
        if dp.exists():
            dp.write_text(direct(dp, b))
            print(f"{code}: story and direct")
        else:
            print(f"{code}: story (no direct script yet)")
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
