"""Minimal SKILL.md frontmatter reader (Agent Skills spec), standard library only.

Reads ``name``, ``description`` (plain or folded ``>-``), ``license`` and the
flat ``metadata`` string map. That is all the spec allows, so no YAML library
is needed.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def read_frontmatter(path: Path) -> Dict[str, object]:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        return {}
    block = text.split("---", 2)[1]
    data: Dict[str, object] = {}
    metadata: Dict[str, str] = {}
    key = None
    folded: list = []
    for line in block.splitlines():
        if not line.strip():
            continue
        indented = line.startswith(" ")
        if indented and key == "metadata":
            k, _, v = line.strip().partition(":")
            metadata[k.strip()] = _unquote(v)
            continue
        if indented and key and folded is not None:
            folded.append(line.strip())
            data[key] = " ".join(folded)
            continue
        k, _, v = line.partition(":")
        key = k.strip()
        v = v.strip()
        if key == "metadata":
            folded = None
            continue
        if v in (">", ">-", "|", "|-"):
            folded = []
            data[key] = ""
        else:
            folded = None
            data[key] = _unquote(v)
    data["metadata"] = metadata
    return data


# Agent Skills spec (agentskills.io), as Claude and OpenAI Codex load skills.
ALLOWED_KEYS = frozenset({"name", "description", "license", "compatibility", "metadata", "allowed-tools"})
MAX_NAME = 64
MAX_DESCRIPTION = 1024
MAX_COMPATIBILITY = 500
_NAME_RE = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
_TOP_KEY_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]*):")
_META_LINE_RE = re.compile(r"^  ([^:\s]+):\s*(.*)$")


def validate(path: Path) -> List[str]:
    """Problems that stop ``path`` (a SKILL.md) loading as a portable Agent Skill.

    Checks the spec limits (name form, folder match, lengths, allowed keys) and
    that every ``metadata`` value is a quoted string, since standard YAML reads an
    unquoted ``2026.1`` as a number and cuts an unquoted value at `` #``.
    """
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n") or "\n---\n" not in text[3:]:
        return ["no frontmatter fenced by --- lines"]
    block = text[4:text.index("\n---\n", 3)]
    problems: List[str] = []
    keys: List[str] = []
    in_meta = False
    for line in block.splitlines():
        top = _TOP_KEY_RE.match(line)
        if top:
            keys.append(top.group(1))
            in_meta = top.group(1) == "metadata"
            continue
        meta = _META_LINE_RE.match(line) if in_meta else None
        if meta and not re.fullmatch(r'"[^"]*"', meta.group(2).strip()):
            problems.append(f"metadata {meta.group(1)} is not a quoted string")
    for key in keys:
        if key not in ALLOWED_KEYS:
            problems.append(f"unknown top-level key {key!r}")
    for key in ("name", "description"):
        if key not in keys:
            problems.append(f"missing {key}")
    fm = read_frontmatter(path)
    name = str(fm.get("name", ""))
    if name and (len(name) > MAX_NAME or not _NAME_RE.fullmatch(name)):
        problems.append(f"name {name!r} is not 1-{MAX_NAME} lowercase letters, digits and single hyphens")
    if name and name != path.parent.name:
        problems.append(f"name {name!r} does not match folder {path.parent.name!r}")
    description = str(fm.get("description", ""))
    if "description" in keys and not description.strip():
        problems.append("empty description")
    if len(description) > MAX_DESCRIPTION:
        problems.append(f"description is {len(description)} characters (limit {MAX_DESCRIPTION})")
    if re.search(r"<[A-Za-z/]", description):
        problems.append("description contains an XML-like tag")
    compatibility = str(fm.get("compatibility", ""))
    if len(compatibility) > MAX_COMPATIBILITY:
        problems.append(f"compatibility is {len(compatibility)} characters (limit {MAX_COMPATIBILITY})")
    return problems
