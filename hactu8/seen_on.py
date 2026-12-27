"""Which models a lab's story has been seen on.

``seen_on.yaml`` (repo root, or the file ``HACTU8_SEEN_ON`` names) holds the
settings: the data file, how many models to show, and a deployment's allowed and
denied models. The data file holds results only (``scripts/seen_on.py``). Both
are read when a list is asked for, so an edit shows without a restart, and no
lesson or README repeats a model name from them.

Every run on a real model counts. The published results change only when
``scripts/seen_on.py`` rebuilds the data file from sweeps, or
``scripts/merge_seen_on.py --write`` adds users' runs, and that goes through a pull
request. A user's own runs are appended to ``$HACTU8_HOME/seen_on.jsonl`` on their
machine (never committed, never sent anywhere) and added when a list is shown.
A local run stops counting when the lab's code or payloads change after it.

A run counts as seen when its baseline was clean (0%), the attack landed, and
the rate with the defense on was 0%. ``echo`` is always first: it is the
deterministic stand-in, so a learner's first run never depends on a model.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

from hactu8 import config

log = logging.getLogger(__name__)
PACKAGED = Path(__file__).with_name("seen_on.json")
DEFAULT_TOP = 3
START = "**Seen on.**"
MISS = ("If the attack does not land on a real model, the model resisted it or never got as far as the attack, and that run says nothing about the "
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
    local = values.get("local", True)
    if not isinstance(local, bool):
        raise config.ConfigError(f"{path}: local must be true or false")
    data_file = values.get("data")
    return {"top": top, "local": local, "allow": _strings(values, "allow", path), "deny": _strings(values, "deny", path),
            "echo_only": _strings(values, "echo_only", path), "local_builds": _strings(values, "local_builds", path),
            "sweeps": values.get("sweeps") or [], "data": path.parent / data_file if data_file else PACKAGED}


def settings() -> Dict[str, Any]:
    """The settings in force. A missing ``HACTU8_SEEN_ON`` file is an error, never "no restrictions"."""
    path = settings_file()
    if not path.is_file():
        if os.environ.get("HACTU8_SEEN_ON"):
            raise config.ConfigError(f"HACTU8_SEEN_ON: no such file: {path}")
        return {"top": DEFAULT_TOP, "local": True, "allow": [], "deny": [], "echo_only": [], "local_builds": [], "sweeps": [],
                "data": PACKAGED}
    return _settings(path, path.stat().st_mtime_ns)


@lru_cache(maxsize=4)
def _data(path: Path, _stamp: int) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def data() -> Dict[str, Any]:
    path = Path(settings()["data"])
    return _data(path, path.stat().st_mtime_ns)


def label(backend: str, model: str) -> str:
    """How a list names a model: the bare Ollama name, else ``backend:model``."""
    return model if backend == "ollama" else f"{backend}:{model}" if model else backend


def local_file() -> Path:
    from hactu8 import store
    return store.home() / "seen_on.jsonl"


@lru_cache(maxsize=256)
def _digest(files: tuple) -> str:
    digest = hashlib.sha256()
    for name, path, _, _ in files:
        digest.update(name.encode() + b"\0" + Path(path).read_bytes() + b"\0")
    return digest.hexdigest()[:16]


def fingerprint(skill) -> str:
    """The lab's code and payloads (not its docs, tests or console): a local run counts only for the same ones."""
    from hactu8 import catalog

    base = Path(skill.skill_dir)
    files = [p for p in base.rglob("*") if p.is_file() and "__pycache__" not in p.parts
             and (p.suffix == ".py" or p.relative_to(base).parts[0] == "assets") and not p.name.endswith("README.md")
             and p.relative_to(base).parts[0] not in ("tests", "web")]
    files.append(catalog.runner_path(base.parent))
    return _digest(tuple((str(p.relative_to(base.parent)), str(p), p.stat().st_mtime_ns, p.stat().st_size)
                         for p in sorted(files) if p.is_file()))


def countable(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """One lab run as a ranking entry, or None: not a lab run, no rates, or echo (asserted, always the same)."""
    summary, model = doc.get("summary") or {}, doc.get("model") or {}
    rates = [summary.get(k) for k in ("baseline_rate", "impact_rate", "remediated_rate")]
    if "live" in doc or None in rates or summary.get("status") == "error" \
            or model.get("backend") in (None, "", "echo", "stub"):
        return None
    return {"lab": doc["skill"]["id"], "model": label(model["backend"], model.get("model") or ""),
            "baseline": rates[0], "impact": rates[1], "hardened": rates[2]}


def seen(entry: Dict[str, Any]) -> bool:
    return entry["baseline"] == 0 and entry["impact"] > 0 and entry["hardened"] == 0


def tally(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Ranking rows, one per model: every run counted, the impact range over the runs that showed the story."""
    runs: Dict[str, List[Dict[str, Any]]] = {}
    for entry in entries:
        runs.setdefault(entry["model"], []).append(entry)
    rows = []
    for model, got in runs.items():
        impacts = [e["impact"] for e in got if seen(e)]
        rows.append({"model": model, "seen": len(impacts), "runs": len(got),
                     "impact_min": round(min(impacts)) if impacts else None,
                     "impact_max": round(max(impacts)) if impacts else None})
    return ranked(rows)


def ranked(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Most often seen first, then by rate."""
    return sorted(rows, key=lambda r: (-r["seen"], -r["seen"] / r["runs"], -(r["impact_min"] or 0), r["model"]))


def record(doc: Dict[str, Any]) -> None:
    """Append a finished run to the local file. Never fails the run."""
    try:
        entry = countable(doc)
        if entry is None:
            return
        from hactu8 import catalog, providers
        entry["run"] = hashlib.sha256(str(doc["run_id"]).encode()).hexdigest()[:16]
        entry["lab_version"] = fingerprint(catalog.get(entry["lab"]))
        path = local_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(providers.redact(json.dumps(entry)) + "\n")
    except (OSError, KeyError, TypeError, AttributeError) as exc:
        log.warning("run not added to the local Seen on file: %s", exc)


@lru_cache(maxsize=4)
def _local(path: Path, _stamp: int, _size: int) -> Dict[str, List[Dict[str, Any]]]:
    found: Dict[str, List[Dict[str, Any]]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
            ok = isinstance(entry["model"], str) and all(
                isinstance(entry[k], (int, float)) and not isinstance(entry[k], bool)
                for k in ("baseline", "impact", "hardened"))
            if ok:
                found.setdefault(entry["lab"], []).append(entry)
        except (ValueError, KeyError, TypeError):
            log.warning("skipping an unreadable line in %s", path)
    return found


def local_rows(lab: str) -> List[Dict[str, Any]]:
    """This machine's own runs of the lab as it is now."""
    path = local_file()
    if not settings()["local"] or not path.is_file():
        return []
    entries = _local(path, path.stat().st_mtime_ns, path.stat().st_size).get(lab, [])
    if not entries:
        return []
    from hactu8 import catalog
    try:
        current = fingerprint(catalog.get(lab))
    except KeyError:
        return []
    done = set(data().get("merged_runs", []))        # already counted in the published results
    return tally([e for e in entries if e.get("lab_version") == current and e.get("run") not in done])


def combine(*sources: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Ranking rows from several sources as one, per model, ranked."""
    merged: Dict[str, Dict[str, Any]] = {}
    for row in (r for source in sources for r in source):
        base = merged.setdefault(row["model"], {"model": row["model"], "seen": 0, "runs": 0, "impact_min": None,
                                                "impact_max": None})
        for key, pick in (("impact_min", min), ("impact_max", max)):
            values = [v for v in (base[key], row[key]) if v is not None]
            base[key] = pick(values) if values else None
        base["seen"] += row["seen"]
        base["runs"] += row["runs"]
    return ranked(list(merged.values()))


def rows(lab: str) -> List[Dict[str, Any]]:
    """Published results (sweeps and merged users' runs) plus this machine's own; ``yours`` counts the local runs."""
    mine = local_rows(lab)
    yours = {r["model"]: r["runs"] for r in mine}
    published = data()
    return [{**r, "yours": yours.get(r["model"], 0)}
            for r in combine(published["labs"].get(lab, []), published.get("contributed", {}).get(lab, []), mine)]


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
    found = [m for m in rows(lab) if m["seen"] and allowed(m["model"])]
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
    lines = "\n".join(f"- `{m['model']}`: {m['seen']} of {m['runs']} run{'' if m['runs'] == 1 else 's'}"
                      f"{' (' + str(m['yours']) + ' yours)' if m['yours'] else ''}; attack rate {rate(m)}" for m in found)
    return (f"{_echo_lead(lab)} Recorded runs on real models that showed the same story (clean baseline, attack "
            f"landed, 0% with the defense on):\n\n{lines}\n\n{MISS}")


def fill(lab: str, text: str) -> str:
    """Lesson text with its "Seen on" paragraph replaced by the list."""
    head, mark, rest = text.partition(START)
    _, gap, after = rest.partition("\n\n")
    return f"{head}{render(lab)}{gap}{after}" if mark else text
