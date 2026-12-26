"""App profiles and role tracks: views over the same labs, never new labs.

An **app profile** is the kind of application you build or run. Each lab says which
profiles its attack applies to (``hactu8.profiles`` in SKILL.md, ids from
``PROFILES``). Within a profile, labs are ordered by the attack ranking draft
(``docs/ranking/ranking.json``), highest risk first; a lab the ranking has not
scored follows, in learning-path order. The ranking is a draft for team review, so
every view says which order it used.

A **role track** is who you are:

- ``red``, *Run with the wolves* (red team): the labs grouped by attack technique
  family (``hactu8/techniques.py``), each with its Going deeper payload to rewrite.
- ``blue``, *Protect the lamb* (blue team): the controls the labs teach
  (``hactu8.protections``), from designing the attack out to screening its words.
  A lab appears under every control it uses, which shows how the controls stack.

Pick a profile and a track to get one ordered path, e.g. "pays money, as the
defender". Everything here is read from lab metadata, the technique catalog and
the ranking; nothing is scored or graded.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from hactu8 import catalog, defenses, protections, techniques

# (id, title, who it is for). The six deployment profiles of the attack ranking draft.
PROFILES: Tuple[Tuple[str, str, str], ...] = (
    ("chat", "Chat assistant", "A chat assistant with no tools and no retrieval."),
    ("docs", "Reads documents", "An assistant that reads documents, email, web pages or a knowledge base (RAG)."),
    ("tools", "Agent with tools", "A single agent that calls tools, APIs or MCP servers, drives a browser or runs code."),
    ("multi", "Several agents", "Several agents that pass messages, tasks or memory to each other."),
    ("pay", "Pays or approves money", "An agent that pays, buys or approves money."),
    ("model", "Trains or serves models",
     "An organization that trains, fine-tunes, hosts or serves models, including classifiers and scoring models."),
)
PROFILE_IDS = tuple(p[0] for p in PROFILES)

# (id, whimsical name, plain name, what you do)
TRACKS: Tuple[Tuple[str, str, str, str], ...] = (
    ("red", "Run with the wolves", "Red team",
     "Be the attacker. Labs grouped by technique; in each, rewrite the payload and see what still lands."),
    ("blue", "Protect the lamb", "Blue team",
     "Be the defender. The controls the labs teach, from designing the attack out to screening its words, "
     "and the labs that show where each one holds and where it stops."),
)
TRACK_IDS = tuple(t[0] for t in TRACKS)

# Blue track: control kinds in teaching order. Design the attack out first; screen words last,
# since a screen is one layer and never the only one.
KIND_ORDER = ("architectural", "lab_hardening", "gateway_control", "protectogw_rule")
KIND_NOTES = {
    "architectural": "Change the design so the attack has nothing to work with.",
    "lab_hardening": "Policies the application enforces in code at run time, whatever the model says.",
    "gateway_control": "Checks a gateway applies to everything that passes through it.",
    "protectogw_rule": "Screens that read the words. Useful, and never the only layer.",
}

RANKING_FILE = Path("docs") / "ranking" / "ranking.json"
RANKING_LABEL = "attack ranking draft v0.1, for team review"
BANDS = ((12, "critical"), (9, "high"), (6, "medium"), (0, "low"))


class ProfileError(ValueError):
    pass


def profile(profile_id: str) -> Tuple[str, str, str]:
    for p in PROFILES:
        if p[0] == profile_id:
            return p
    raise ProfileError(f"unknown profile {profile_id!r}: choose one of {', '.join(PROFILE_IDS)}")


def track(track_id: str) -> Tuple[str, str, str, str]:
    for t in TRACKS:
        if t[0] == track_id:
            return t
    raise ProfileError(f"unknown track {track_id!r}: choose red or blue")


def unknown(ids: List[str]) -> List[str]:
    return [i for i in ids if i not in PROFILE_IDS]


def ranking_scores(root: Optional[Path] = None) -> Dict[str, float]:
    """Each ranked lab's score, 1 to 16, as the ranking draft computes it.

    likelihood = mean(Access, Success) where a real-model run measured Success, else Access;
    impact = mean(Harm, Spread); score = likelihood x impact. No file -> no scores.
    """
    path = (root or catalog.find_root()) / RANKING_FILE
    if not path.is_file():
        return {}
    out: Dict[str, float] = {}
    for row in json.loads(path.read_text(encoding="utf-8")):
        likelihood = (row["A"] + row["S"]) / 2 if row.get("S") else row["A"]
        out[row["id"]] = round(likelihood * (row["H"] + row["P"]) / 2, 2)
    return out


def band(score: Optional[float]) -> str:
    if score is None:
        return ""
    return next(name for floor, name in BANDS if score >= floor)


def _families() -> Dict[str, str]:
    """Lab id -> its technique family (the most common among its techniques)."""
    counts: Dict[str, Counter] = {}
    for tech in techniques.TECHNIQUES.values():
        for lab in tech["labs"]:
            counts.setdefault(lab, Counter())[tech["family"]] += 1
    order = list(techniques.FAMILIES)
    return {lab: sorted(c.items(), key=lambda kv: (-kv[1], order.index(kv[0])))[0][0] for lab, c in counts.items()}


def _has_going_deeper(skill: catalog.Skill) -> bool:
    lesson = Path(skill.skill_dir) / "LESSON.md"
    return lesson.is_file() and "\n## Going deeper" in lesson.read_text(encoding="utf-8")


def _steps(skills: List[catalog.Skill]) -> Dict[str, int]:
    return {s.id: step for step, s in enumerate(catalog.path_order(skills), start=1)}


def _item(skill: catalog.Skill, steps: Dict[str, int], scores: Dict[str, float]) -> dict:
    score = scores.get(skill.id)
    return {"id": skill.id, "owasp": skill.owasp, "risk": skill.risk, "step": steps.get(skill.id, 0),
            "score": score, "band": band(score), "profiles": list(skill.profiles),
            "protections": list(skill.protections), "payload": skill.payload}


def _in(skills: List[catalog.Skill], profile_id: str = "") -> List[catalog.Skill]:
    if profile_id:
        profile(profile_id)
        return [s for s in skills if profile_id in s.profiles]
    return list(skills)


def profile_view(skills: List[catalog.Skill], profile_id: str, root: Optional[Path] = None) -> dict:
    """One profile: its labs, highest ranked risk first, each with the controls that apply."""
    pid, title, summary = profile(profile_id)
    steps, scores = _steps(skills), ranking_scores(root)
    labs = sorted(_in(skills, pid), key=lambda s: (-(scores.get(s.id) or -1), steps.get(s.id, 999), s.id))
    return {"id": pid, "title": title, "summary": summary,
            "order": RANKING_LABEL if scores else "learning path",
            "labs": [_item(s, steps, scores) for s in labs]}


def red_track(skills: List[catalog.Skill], profile_id: str = "", root: Optional[Path] = None) -> dict:
    """Run with the wolves: labs by technique family, family order from the technique catalog."""
    tid, name, plain, summary = track("red")
    steps, scores, fams = _steps(skills), ranking_scores(root), _families()
    groups = []
    for fam, fam_title in techniques.FAMILIES.items():
        labs = sorted((s for s in _in(skills, profile_id) if fams.get(s.id) == fam),
                      key=lambda s: (steps.get(s.id, 999), s.id))
        if labs:
            groups.append({"id": fam, "title": fam_title, "labs": [
                {**_item(s, steps, scores), "going_deeper": _has_going_deeper(s)} for s in labs]})
    return {"id": tid, "name": name, "plain": plain, "summary": summary, "profile": profile_id, "groups": groups}


def blue_track(skills: List[catalog.Skill], profile_id: str = "", root: Optional[Path] = None) -> dict:
    """Protect the lamb: controls by kind (design first, word screens last), each with the labs that teach it."""
    tid, name, plain, summary = track("blue")
    steps, scores = _steps(skills), ranking_scores(root)
    chosen = _in(skills, profile_id)
    groups = []
    for kind in KIND_ORDER:
        controls = []
        for cid in (c for c, k in defenses.KIND.items() if k == kind):
            labs = sorted((s for s in chosen if cid in s.protections), key=lambda s: (steps.get(s.id, 999), s.id))
            if labs:
                controls.append({"id": cid, "title": protections.CATALOG[cid]["title"],
                                 "labs": [_item(s, steps, scores) for s in labs]})
        controls.sort(key=lambda c: (-len(c["labs"]), c["title"].lower()))
        if controls:
            groups.append({"id": kind, "title": defenses.KINDS[kind], "note": KIND_NOTES[kind],
                           "controls": controls})
    return {"id": tid, "name": name, "plain": plain, "summary": summary, "profile": profile_id, "groups": groups}


def track_view(skills: List[catalog.Skill], track_id: str, profile_id: str = "",
               root: Optional[Path] = None) -> dict:
    track(track_id)
    return (red_track if track_id == "red" else blue_track)(skills, profile_id, root)


def overview(skills: List[catalog.Skill], root: Optional[Path] = None) -> dict:
    """Every profile with its lab count, and both tracks."""
    return {
        "profiles": [{"id": pid, "title": title, "summary": summary,
                      "labs": sum(pid in s.profiles for s in skills)} for pid, title, summary in PROFILES],
        "tracks": [{"id": tid, "name": name, "plain": plain, "summary": summary}
                   for tid, name, plain, summary in TRACKS],
        "order": RANKING_LABEL if ranking_scores(root) else "learning path",
        "unprofiled": sorted(s.id for s in skills if not s.profiles),
    }
