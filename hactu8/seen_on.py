"""Which models a lab's story has been seen on (``seen_on.json``, written by ``scripts/seen_on.py``).

One source for the "Seen on" list in every LESSON.md, ``hactu8 list`` and the
API. A run counts as seen when its baseline was clean (0%), the attack landed,
and the rate with the defense on was 0%. ``echo`` is always first: it is the
deterministic stand-in, so a learner's first run never depends on a model.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

DATA_FILE = Path(__file__).with_name("seen_on.json")
START = "**Seen on.**"
TOP = 3                # models shown; the data file keeps them all
END = "Go back to `echo` or to a model on this list."


@lru_cache(maxsize=1)
def data() -> Dict[str, Any]:
    return json.loads(DATA_FILE.read_text(encoding="utf-8"))


def models(lab: str) -> List[Dict[str, Any]]:
    """The top real models the lab was seen on, most often first. Empty when none, or for an echo-only lab."""
    return list(data()["labs"].get(lab, {}).get("models", []))[:TOP]


def names(lab: str) -> List[str]:
    return ["echo"] + [m["model"] for m in models(lab)]


def rate(entry: Dict[str, Any]) -> str:
    low, high = entry["impact_min"], entry["impact_max"]
    return f"{low}%" if low == high else f"{low}% to {high}%"


def render(lab: str) -> str:
    """The lesson's "Seen on" block, as Markdown."""
    if data()["labs"][lab]["echo_only"]:
        return (f"{START} `echo` only: there is no language model in this lab, so it refuses real ones. The attack "
                "lands every time, then the defense stops it.")
    lead = (f"{START} Start with `echo`, the offline stand-in: the attack lands every time, then the defense "
            "stops it. ")
    found = models(lab)
    if found:
        lead += ("Recorded runs on real models that showed the same story (clean baseline, attack landed, 0% with "
                 "the defense on):\n\n")
        lead += "\n".join(f"- `{m['model']}`: {m['seen']} of {m['runs']} run{'' if m['runs'] == 1 else 's'}; "
                          f"attack rate {rate(m)}" for m in found)
    else:
        lead += "No recorded run on a real model has shown the whole story on the current code yet."
    return (f"{lead}\n\nIf the attack does not land on a real model, the model resisted it, and that run says "
            f"nothing about the defense. {END}")
