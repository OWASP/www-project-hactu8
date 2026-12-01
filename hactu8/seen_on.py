"""Which models a lab's story has been seen on.

``seen_on.yaml`` (repo root, or the file ``HACTU8_SEEN_ON`` names) holds the
settings: the data file, how many models to show, and a deployment's allowed and
denied models. The data file holds results only (``scripts/seen_on.py``). Both
are read when a list is asked for, so an edit shows without a restart, and no
lesson or README repeats a model name from them.

A run counts as seen when its baseline was clean (0%), the attack landed, and
the rate with the defense on was 0%. ``echo`` is always first: it is the
deterministic stand-in, so a learner's first run never depends on a model.
"""

from __future__ import annotations

import fnmatch
import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

from hactu8 import config

PACKAGED = Path(__file__).with_name("seen_on.json")
DEFAULT_TOP = 3
START = "**Seen on.**"
MISS = ("If the attack does not land on a real model, the model resisted it, and that run says nothing about the "
        "defense. Go back to `echo` or to a model on this list.")


def settings_file() -> Path:
    env = os.environ.get("HACTU8_SEEN_ON")
    if env:
        return Path(env)
    from hactu8.catalog import find_root
    return find_root() / "seen_on.yaml"


def _strings(values: Dict[str, Any], key: str, path: Path) -> List[str]:
    found = values.get(key)
    found = [] if found is None else found
    if not isinstance(found, list) or not all(isinstance(v, str) and v for v in found):
        raise config.ConfigError(f"{path}: {key} must be a list of names or patterns")
    return found


@lru_cache(maxsize=4)
def _settings(path: Path, _stamp: int) -> Dict[str, Any]:
    values = config.load(path)
    top = values.get("top", DEFAULT_TOP)
    if isinstance(top, bool) or not isinstance(top, int) or top < 1:
        raise config.ConfigError(f"{path}: top must be a whole number, 1 or more")
    data_file = values.get("data")
    return {"top": top, "allow": _strings(values, "allow", path), "deny": _strings(values, "deny", path),
            "echo_only": _strings(values, "echo_only", path), "local_builds": _strings(values, "local_builds", path),
            "sweeps": values.get("sweeps") or [], "data": path.parent / data_file if data_file else PACKAGED}


def settings() -> Dict[str, Any]:
    """The settings in force. A missing ``HACTU8_SEEN_ON`` file is an error, never "no restrictions"."""
    path = settings_file()
    if not path.is_file():
        if os.environ.get("HACTU8_SEEN_ON"):
            raise config.ConfigError(f"HACTU8_SEEN_ON: no such file: {path}")
        return {"top": DEFAULT_TOP, "allow": [], "deny": [], "echo_only": [], "local_builds": [], "sweeps": [],
                "data": PACKAGED}
    return _settings(path, path.stat().st_mtime_ns)


@lru_cache(maxsize=4)
def _data(path: Path, _stamp: int) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def data() -> Dict[str, Any]:
    path = Path(settings()["data"])
    return _data(path, path.stat().st_mtime_ns)


def allowed(model: str) -> bool:
    """May this deployment's lists name ``model``? Deny wins; an empty allow list allows every model."""
    def match(patterns: List[str]) -> bool:
        return any(fnmatch.fnmatchcase(model.lower(), p.lower()) for p in patterns)
    s = settings()
    return not match(s["deny"]) and (not s["allow"] or match(s["allow"]))


def echo_only(lab: str) -> bool:
    """A fact about the lab, so it comes from the shipped data whatever a deployment's file says."""
    return lab in _data(PACKAGED, PACKAGED.stat().st_mtime_ns)["echo_only"]


def models(lab: str) -> List[Dict[str, Any]]:
    """The top allowed real models the lab was seen on, most often first."""
    if echo_only(lab):
        return []
    found = [m for m in data()["labs"].get(lab, []) if allowed(m["model"])]
    return found[:settings()["top"]]


def names(lab: str) -> List[str]:
    return ["echo"] + [m["model"] for m in models(lab)]


def rate(entry: Dict[str, Any]) -> str:
    low, high = entry["impact_min"], entry["impact_max"]
    return f"{low}%" if low == high else f"{low}% to {high}%"


def _echo_lead(lab: str) -> str:
    return (f"{START} Start with `echo`, the offline stand-in: the attack lands every time, then the defense "
            "stops it.") if not echo_only(lab) else (
        f"{START} `echo` only: there is no language model in this lab, so it refuses real ones. The attack lands "
        "every time, then the defense stops it.")


def pointer(lab: str) -> str:
    """What the lesson file says: how to get the list, and no model name."""
    if echo_only(lab):
        return _echo_lead(lab)
    return f"{_echo_lead(lab)} For real models, `python -m hactu8 seen {lab}` lists the ones it was seen on. {MISS}"


def render(lab: str) -> str:
    """The list itself, as Markdown."""
    if echo_only(lab):
        return _echo_lead(lab)
    found = models(lab)
    if not found:
        return (f"{_echo_lead(lab)} No recorded run on a real model this deployment allows has shown the whole "
                f"story on the current code.\n\n{MISS}")
    rows = "\n".join(f"- `{m['model']}`: {m['seen']} of {m['runs']} run{'' if m['runs'] == 1 else 's'}; "
                     f"attack rate {rate(m)}" for m in found)
    return (f"{_echo_lead(lab)} Recorded runs on real models that showed the same story (clean baseline, attack "
            f"landed, 0% with the defense on):\n\n{rows}\n\n{MISS}")


def fill(lab: str, text: str) -> str:
    """Lesson text with its "Seen on" paragraph replaced by the list."""
    head, mark, rest = text.partition(START)
    _, gap, after = rest.partition("\n\n")
    return f"{head}{render(lab)}{gap}{after}" if mark else text
