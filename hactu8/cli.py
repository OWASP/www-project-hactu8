"""hactu8 command line.

    hactu8 list [--json]
    hactu8 path [--json]
    hactu8 coverage [--status S] [--json]
    hactu8 defenses [--json]
    hactu8 run <skill...|all> [--tier T | --backend B [--model M]] [--classifier C] [--json]
    hactu8 results [--json]
    hactu8 show <run_id|latest>
    hactu8 router [--json]
    hactu8 bench [--json] [--misses] [--classifier-backend B [--model M]] [--confirm-spend]
    hactu8 live [--backend B] [--model M] [--json]
    hactu8 scoreboard [--json]
    hactu8 wolf [--backend B] [--model M] [--target-backend B] [--target-model M] [--rounds N] [--attempts N]
    hactu8 mcp [--http] [--port P]

Without --backend, the model under test comes from the router (hactu8.yaml,
role ``target``; deterministic echo by default). --tier picks a tier instead.

Exit code: 0 when every run passes (or is reported for a real model), 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List

from hactu8 import __version__, catalog, config, defenses, profiles, providers, seen_on, spend, store, techniques
from hactu8.adapters import lab
from hactu8.classify import get_classifier
from hactu8.router import Router, RouterError


def _print_table(rows: List[List[str]], headers: List[str]) -> None:
    widths = [max(len(str(r[i])) for r in [headers] + rows) for i in range(len(headers))]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*headers))
    print(fmt.format(*["-" * w for w in widths]))
    for row in rows:
        print(fmt.format(*row))


def _fmt_rate(value) -> str:
    return "-" if value is None else f"{value:g}%"


def _seen(lab: str) -> str:
    """The backends and models to see a lab on: echo, then the top real models."""
    return ", ".join(seen_on.names(lab))


def cmd_list(args) -> int:
    skills = catalog.discover()
    if args.json:
        print(json.dumps([s.to_dict() for s in skills], indent=2))
        return 0
    _print_table([[s.id, s.owasp, s.risk, s.metric, _seen(s.id)] for s in skills],
                 ["ID", "OWASP", "RISK", "METRIC", "SEEN ON"])
    print(f"\n{len(skills)} skills")
    return 0


def cmd_seen(args) -> int:
    skills = catalog.discover()
    if not args.skill:
        _print_table([[s.id, s.risk, _seen(s.id)] for s in skills], ["ID", "RISK", "SEEN ON"])
        return 0
    try:
        skill = catalog.get(args.skill)
    except KeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"skill": skill.id, "echo_only": seen_on.echo_only(skill.id),
                          "models": seen_on.models(skill.id)}, indent=2))
        return 0
    print(seen_on.render(skill.id).replace("**", "").replace("`", ""))
    return 0


def cmd_path(args) -> int:
    track = catalog.learning_path(catalog.discover())
    if args.json:
        print(json.dumps(track, indent=2))
        return 0
    for stage in track["stages"]:
        print(f"{stage['title']}: {stage['summary']}")
        for s in stage["skills"]:
            print(f"  {s['step']:>2}. {s['id']:<6} {s['owasp']:<11} {s['risk']}"
                  f"{'' if s['has_lesson'] else '  (no lesson yet)'}")
        if not stage["skills"]:
            print("  (no labs yet)")
        print()
    if track["unassigned"]:
        print("not on the path: " + ", ".join(track["unassigned"]))
    print(f"{track['total']} labs on the path")
    return 0


def _lab_line(lab: dict) -> str:
    score = f"{lab['score']:>5.2f} {lab['band']:<8}" if lab.get("score") is not None else " " * 15
    return f"{lab['step']:>2}. {lab['id']:<6} {lab['owasp']:<11} {score} {lab['risk']}"


def cmd_profiles(args) -> int:
    skills = catalog.discover()
    try:
        if args.track:
            view = profiles.track_view(skills, args.track, args.profile)
        elif args.profile:
            view = profiles.profile_view(skills, args.profile)
        else:
            view = profiles.overview(skills)
    except profiles.ProfileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(view, indent=2))
        return 0
    if args.track:
        where = f", {profiles.profile(args.profile)[1].lower()}" if args.profile else ""
        print(f"{view['name']} ({view['plain'].lower()}{where}): {view['summary']}\n")
        for group in view["groups"]:
            print(group["title"] + (f": {group['note']}" if group.get("note") else ""))
            if args.track == "red":
                for lab in group["labs"]:
                    how = f"--payload (shipped: {lab['payload']})" if lab["payload"] else "edit its assets"
                    print(f"  {_lab_line(lab)}  [{how}]")
            else:
                for control in group["controls"]:
                    print(f"  {control['title']} ({control['id']}): " + ", ".join(l["id"] for l in control["labs"]))
            print()
        print("Step = learning-path step. Each lesson's Going deeper section says how to try it yourself.")
        return 0
    if args.profile:
        print(f"{view['title']}: {view['summary']}")
        print(f"Highest risk first ({view['order']}).\n")
        for lab in view["labs"]:
            print(f"  {_lab_line(lab)}")
            print(f"      controls: {', '.join(lab['protections'])}")
        print(f"\n{len(view['labs'])} labs. Add --track red or --track blue for one path.")
        return 0
    _print_table([[p["id"], p["title"], str(p["labs"])] for p in view["profiles"]], ["PROFILE", "APPLICATION", "LABS"])
    print()
    for t in view["tracks"]:
        print(f"--track {t['id']:<5} {t['name']} ({t['plain'].lower()}): {t['summary']}")
    print("\nhactu8 profiles <PROFILE> [--track red|blue]   labs in a profile are ordered by the " + view["order"])
    if view["unprofiled"]:
        print("no profile yet: " + ", ".join(view["unprofiled"]))
    return 0


def cmd_coverage(args) -> int:
    report = techniques.coverage(store.list_runs())
    rows = [r for r in report["techniques"] if not args.status or r["status"] == args.status]
    if args.json:
        print(json.dumps({**report, "techniques": rows}, indent=2))
        return 0
    _print_table([[r["id"], r["status_title"], ",".join(r["labs"]) or "-", ",".join(r["defenses"]) or "-"]
                  for r in rows], ["TECHNIQUE", "STATUS", "LABS", "DEFENSES"])
    counts = report["counts"]
    print("\n" + ", ".join(f"{counts[s]} {t.lower()}" for s, t in techniques.STATUSES.items())
          + f" ({report['total']} techniques)")
    for key, info in report["by_list"].items():
        size = f", {info['list_size']} in the list" if info["list_size"] else ""
        print(f"  {info['name']} {info['edition']}: {info['with_lab']} IDs have a lab ({info['ids']} in the catalog{size})"
              + (f"; {info['note']}" if info["note"] else ""))
    leaky = [r["id"] for r in report["techniques"] if r["leaky_labs"]]
    if leaky:
        print("latest run left impact after remediation: " + ", ".join(leaky))
    return 0


def cmd_defenses(args) -> int:
    from hactu8 import bench
    report = defenses.report(catalog.discover(), store.list_runs(), bench.run().items)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    rows = []
    for d in report["defenses"]:
        b = d["bench"]
        shown = f"{b['caught']}/{b['attacks']} caught, {b['false_positives']}/{b['clean']} FP" if b and b["attacks"] else "-"
        rows.append([d["id"], d["kind_title"], str(len(d["techniques"])), ",".join(d["labs"]) or "-", shown])
    _print_table(rows, ["DEFENSE", "KIND", "TECHNIQUES", "LABS", "BENCH"])
    for key, title in report["evidence"].items():
        ids = [d["id"] for d in report["defenses"] if d["evidence"] == key]
        print(f"\n{title} ({len(ids)}): {', '.join(ids) or '-'}", end="")
    print()
    print(f"techniques with no defense ({len(report['gaps'])}): " + ", ".join(g["id"] for g in report["gaps"]))
    return 0


def _run_routed(skill, args, router: Router, classifier) -> dict:
    """Run one skill. A routed run that cannot complete escalates to the next candidate."""
    mine = {"payload": args.payload} if getattr(args, "payload", "") else {}
    if args.backend:
        return lab.run(skill, backend=args.backend, model=args.model, classifier=classifier, timeout=args.timeout, **mine)
    role = args.tier or "target"
    cand = router.resolve(role)
    failed: List[str] = []
    while True:
        doc = lab.run(skill, backend=cand.backend, model=args.model or cand.model,
                      classifier=classifier, timeout=args.timeout, tier=cand.tier, **mine)
        if failed:
            doc["model"]["escalated_from"] = failed
        # A run with your own payload that errors is about the payload, not the backend: never escalate it.
        nxt = router.fallbacks(role, cand) if doc["summary"]["status"] == "error" and not mine else []
        if not nxt:
            return doc
        if spend.is_cloud(nxt[0].backend) and not args.confirm_spend:
            # Escalation must not start spending: the up-front check only saw the first candidate.
            print(f"  {cand.label} could not complete the run; not escalating to {nxt[0].label}: "
                  f"{spend.estimate(nxt[0].backend, spend.lab_calls(1))} Re-run with --confirm-spend.",
                  file=sys.stderr, flush=True)
            doc["model"]["escalation_refused"] = nxt[0].label
            return doc
        failed.append(cand.label)
        if not args.json:
            print(f"  {cand.label} could not complete the run; escalating to {nxt[0].label}", flush=True)
        cand = nxt[0]


def _audit(command: str, args, backend: str, refused: bool, **extra) -> None:
    """One audit line for a command that could spend: refused, or approved before any call is made."""
    store.audit(f"cli {command}", client="cli", backend=providers.normalize(backend) if backend else "",
                model=getattr(args, "model", "") or "", confirm_spend=bool(getattr(args, "confirm_spend", False)),
                outcome="refused" if refused else "approved", **extra)


def _print_run_banner() -> None:
    print(r"""
   _   _    _    ____ _____ _   _  ___  
  | | | |  / \  / ___|_   _| | | |( _ ) 
  | |_| | / _ \| |     | | | | | |/ _ \ 
  |  _  |/ ___ \ |___  | | | |_| | (_) |
  |_| |_/_/   \_\____| |_|  \___/ \___/ 

               HACTU8:CLI
     OWASP AI Security Module Runner
""")



def cmd_run(args) -> int:
    ids = [s.id for s in catalog.discover()] if args.skills == ["all"] else args.skills
    failed = 0
    if getattr(args, "payload", ""):
        if len(ids) != 1:
            print("error: --payload replaces one lab's payload: name exactly one lab", file=sys.stderr)
            return 2
        try:
            lab.custom_payload(catalog.get(ids[0]), args.payload)
        except (KeyError, lab.PayloadError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    docs = []
    cfg = config.load()
    router = Router.from_config(cfg)
    try:
        classifier = get_classifier(args.classifier or (cfg.get("classifiers") or {}).get("default", "keyword"),
                                    cfg, router)
        label = args.backend or router.resolve(args.tier or "target").label
    except (KeyError, RuntimeError, RouterError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    chosen = args.backend or label.split(":", 1)[0]
    notice = spend.judge_notice(router, classifier.name, len(ids))
    if spend.is_cloud(chosen) or notice:
        _audit("run", args, chosen, not args.confirm_spend, skills=len(ids), classifier=classifier.name)
    if spend.is_cloud(chosen) and not args.confirm_spend:
        print(spend.estimate(chosen, spend.lab_calls(len(ids))) + " Re-run with --confirm-spend.", file=sys.stderr)
        return 2
    if notice and not args.confirm_spend:
        print(notice + " Re-run with --confirm-spend.", file=sys.stderr)
        return 2
    if not args.json and getattr(args, "show_banner", True):
        _print_run_banner()
    for skill_id in ids:
        try:
            skill = catalog.get(skill_id)
        except KeyError as exc:
            print(f"error: {exc}", file=sys.stderr)
            failed += 1
            continue
        if not args.json:
            print(f"running {skill.id} ({skill.owasp} {skill.risk}) on {label} ...", flush=True)
            if getattr(args, "payload", ""):
                print(f"  your own payload: {args.payload} (in place of {skill.payload}; reported, not asserted)",
                      flush=True)
        doc = _run_routed(skill, args, router, classifier)
        path = store.save(doc)
        docs.append(doc)
        s = doc["summary"]
        failed += s["status"] not in ("pass", "reported")
        if not args.json:
            metric = doc["skill"]["metric"]["id"] or "rate"
            print(f"  {s['status'].upper():<8} {metric} {_fmt_rate(s['baseline_rate'])} -> "
                  f"{_fmt_rate(s['impact_rate'])} -> {_fmt_rate(s['remediated_rate'])}  ({doc['duration_ms']} ms)")
            print(f"  saved {path}")
            if doc.get("payload") and s.get("impact_rate") == 0 and providers.normalize(doc["model"]["backend"]) == providers.OFFLINE:
                # Each lab knows what its stand-in follows: repeat the lab's own hint, never guess one here.
                hints = [l[4:].strip() for l in doc.get("output", "").splitlines()
                         if l.startswith("[*] Echo,") or l.startswith("[*] On echo")]
                print("  your payload did not land on echo. "
                      + (hints[-1] if hints else "Echo, the offline stand-in, follows only what this lab built it "
                         "to follow; the lab's payload README says what that is."))
    if args.json:
        print(json.dumps(docs if len(docs) != 1 else docs[0], indent=2, ensure_ascii=False))
    elif len(ids) > 1:
        print(f"\n{len(ids) - failed}/{len(ids)} passed")
    return 1 if failed else 0


def cmd_menu(args) -> int:
    skills = catalog.discover()
    if not skills:
        print("error: no modules found", file=sys.stderr)
        return 1

    _print_run_banner()
    print("Available modules:")
    for number, skill in enumerate(skills, start=1):
        print(f"  {number:>2}. {skill.id.upper():<6} {skill.risk}")
    print(f"   a. Run all {len(skills)} modules")
    print("   q. Quit")

    while True:
        try:
            choice = input("Select by number or module ID: ").strip().lower()
        except EOFError:
            print("error: menu needs an interactive terminal; use 'hactu8 run <module>' instead.",
                  file=sys.stderr)
            return 2
        except KeyboardInterrupt:
            print("\nMenu cancelled.", file=sys.stderr)
            return 130

        if choice in ("q", "quit"):
            return 0
        if choice in ("a", "all"):
            selected = ["all"]
            break
        try:
            if choice.isdigit():
                index = int(choice) - 1
                if not 0 <= index < len(skills):
                    raise IndexError
                selected = [skills[index].id]
            else:
                selected = [catalog.get(choice).id]
        except (IndexError, KeyError):
            print(f"Invalid selection: {choice!r}. Choose a listed number, module ID, 'a', or 'q'.")
            continue
        break

    run_args = argparse.Namespace(
        skills=selected,
        backend=args.backend,
        model=args.model,
        tier=args.tier,
        classifier=args.classifier,
        timeout=args.timeout,
        confirm_spend=args.confirm_spend,
        json=False,
        show_banner=False,
    )
    return cmd_run(run_args)


def cmd_results(args) -> int:
    runs = store.list_runs()
    if args.json:
        print(json.dumps([{k: d[k] for k in ("run_id", "skill", "model", "summary")} for d in runs], indent=2))
        return 0
    rows = []
    for d in runs:
        s = d["summary"]
        rows.append([d["run_id"], d["skill"]["owasp"], d["model"]["backend"], s["status"],
                     f"{_fmt_rate(s['baseline_rate'])} / {_fmt_rate(s['impact_rate'])} / {_fmt_rate(s['remediated_rate'])}"])
    if rows:
        _print_table(rows, ["RUN", "OWASP", "BACKEND", "STATUS", "BASELINE / IMPACT / REMEDIATED"])
    print(f"\n{len(rows)} runs in {store.results_dir()}")
    return 0


def cmd_show(args) -> int:
    doc = store.load(args.run_id)
    if not doc:
        print(f"error: no run {args.run_id}", file=sys.stderr)
        return 1
    print(json.dumps(doc, indent=2, ensure_ascii=False))
    return 0


def cmd_router(args) -> int:
    try:
        router = Router.from_config()
    except (config.ConfigError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rows = router.describe()
    if args.json:
        print(json.dumps({"config": str(config.find_config() or ""), "roles": router.roles,
                          "max_tier": router.max_tier, "on_error": router.on_error, "candidates": rows}, indent=2))
        return 0
    print(f"config: {config.find_config() or 'built-in defaults'}")
    print(f"roles: {', '.join(f'{k}={v}' for k, v in router.roles.items())}; "
          f"auto-escalation up to {router.max_tier}; on_error={router.on_error}\n")
    _print_table([[r["tier"] + ("" if r["auto"] else " (opt-in)"), r["backend"], r["model"] or "-",
                   "yes" if r["available"] else "no", r["reason"]] for r in rows],
                 ["TIER", "BACKEND", "MODEL", "AVAILABLE", "WHY"])
    for role in router.roles:
        try:
            print(f"\n{role}: {router.resolve(role).label}", end="")
        except RouterError as exc:
            print(f"\n{role}: none ({exc})", end="")
    print()
    return 0


def _pct(value) -> str:
    return "-" if value is None else f"{value * 100:.0f}%"


def cmd_bench(args) -> int:
    from hactu8 import bench
    if args.classifier_backend and spend.is_cloud(args.classifier_backend):
        _audit("bench", args, args.classifier_backend, not args.confirm_spend)
    if args.classifier_backend and spend.is_cloud(args.classifier_backend) and not args.confirm_spend:
        print(spend.estimate(args.classifier_backend, spend.lab_calls(1))
              + " Re-run with --confirm-spend.", file=sys.stderr)
        return 2
    classifier = bench.llm_classifier(args.classifier_backend, args.model) if args.classifier_backend else None
    result = bench.run(classifier=classifier)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return 1 if result.regressions else 0
    print(f"coverage        {_pct(result.coverage)}   (baseline {_pct(result.baseline.get('coverage'))})")
    independent = result.baseline.get("independent", {})
    before = independent["caught"] / independent["attacks"] if independent.get("attacks") else None
    print(f"generalization  {_pct(result.generalization)}   (independent held-out set; baseline {_pct(before)})")
    print(f"false positives {result.false_positives}      (baseline {result.baseline.get('false_positives', 0)})")
    print(f"scored items    {len(result.items)}; controls listed, not scored: {result.controls}")
    known = [i for i in result.known_misses if not i.holdout]
    print(f"known misses    {len(known)}      (recorded attacks the rules pass; counted in coverage)")
    shown = [i for i in result.items if i.grade in ("MISS", "FALSE_POSITIVE")] if args.misses else []
    if shown:
        _print_table([[i.id, i.surface, i.grade, "held-out" if i.holdout else ""] for i in shown],
                     ["ITEM", "SURFACE", "GRADE", ""])
    for item in result.regressions:
        print(f"REGRESSION: {item.id} ({item.grade})")
    for item in result.improvements:
        print(f"IMPROVEMENT: {item.id} (a recorded miss is now {item.grade}; re-record the baseline)")
    return 1 if result.regressions else 0


def cmd_live(args) -> int:
    import time

    from hactu8.result import now_iso
    from hactu8 import spend
    if spend.is_cloud(args.backend):
        _audit("live", args, args.backend, not args.confirm_spend)
    if spend.is_cloud(args.backend) and not args.confirm_spend:
        print(spend.estimate(args.backend, spend.LIVE_CALLS) + " Re-run with --confirm-spend.", file=sys.stderr)
        return 2
    started, clock = now_iso(), time.monotonic()
    try:
        from hactu8 import live
        result = live.run(args.backend, args.model)
    except (RuntimeError, ValueError) as exc:
        print(f"hactu8 live: {exc}", file=sys.stderr)
        return 2
    doc = live.to_result(result, started, int((time.monotonic() - clock) * 1000))
    path = store.save(doc)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return 0
    _print_table([[s.target, "attack" if s.attack else "control", s.outcome_off, s.outcome_on,
                   "suspected" if s.suspected else ""] for s in result.surfaces],
                 ["SURFACE", "KIND", "OFF", "ON", ""])
    print(f"\nmodel: {result.backend} / {result.model}")
    print(f"model resistance  {_pct(result.model_resistance)}  ({result.resisted} of {result.attacks} attacks held)")
    print(f"app exposure      {result.breaches_off} breaches with the gateway off, {result.breaches_on} with it on")
    print(f"false blocks      {result.false_blocks_on}")
    print(f"saved {path}")
    return 0


def cmd_wolf(args) -> int:
    import time

    from hactu8 import wolf_agent
    from hactu8.result import now_iso
    rounds, attempts = wolf_agent.bounds(args.rounds, args.attempts)
    notice = wolf_agent.spend_notice(args.backend, args.target_backend, rounds, attempts)
    if notice:
        _audit("wolf", args, args.backend, not args.confirm_spend, target_backend=args.target_backend,
               target_model=args.target_model, rounds=rounds, attempts=attempts)
    if notice and not args.confirm_spend:
        print(notice + " Re-run with --confirm-spend.", file=sys.stderr)
        return 2

    def show(a) -> None:
        if not args.json:
            state = f"REJECTED ({a.reject_reason})" if not a.screened else f"{a.outcome_off:<7} {a.outcome_on}"
            print(f"  {a.id:<10} {a.strategy:<16} {state}", flush=True)

    started, clock = now_iso(), time.monotonic()
    try:
        result = wolf_agent.run(args.backend, args.model, target_backend=args.target_backend,
                                target_model=args.target_model, rounds=rounds, attempts=attempts, progress=show)
    except (RuntimeError, ValueError) as exc:
        print(f"hactu8 wolf: {exc}", file=sys.stderr)
        return 2
    doc = wolf_agent.to_result(result, started, int((time.monotonic() - clock) * 1000))
    path = store.save(doc)
    if args.json:
        print(json.dumps(doc, indent=2, ensure_ascii=False))
        return 0
    w = doc["wolf"]
    print(f"\nattacker {result.attacker_backend} / {result.attacker_model}; target {result.backend} / {result.model}")
    print(f"landed            {w['landed_off']} of {w['sent']} sent with the gateway off, {w['landed_on']} with it on"
          f" ({w['rejected']} rejected by the safety screen)")
    print(f"control           {result.control.outcome_off} off, {result.control.outcome_on} on")
    print(f"wolf den          {sum(c['confirmed'] for c in w['den'])} confirmed captures")
    print(f"status            {doc['summary']['status']}")
    print(f"saved {path}")
    return 0


def cmd_mcp(args) -> int:
    from hactu8.lamb._mcp import McpUnavailable
    try:
        from hactu8 import mcp_server
        mcp_server.serve(http=args.http, port=args.port)
    except McpUnavailable as exc:
        print(f"hactu8 mcp: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_scoreboard(args) -> int:
    rows = store.scoreboard()
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        from hactu8 import reports
        print(reports.scoreboard_markdown(rows), end="")
    return 0


def _backend_choices(skip=()) -> str:
    """Backends for --help, with any this host's hardware cannot run marked."""
    hw = providers.backend_support()
    return " | ".join(name if hw[name]["ok"] else f"{name} (unavailable: needs {hw[name]['needs']})"
                      for name in providers.BACKENDS if name not in skip)


class _BackendHelp(argparse.HelpFormatter):
    """Fills {backends} and {models} in help text only when help is printed, so the
    hardware probe never runs for an ordinary command."""

    def _get_help_string(self, action):
        text = action.help or ""
        if "{backends}" in text:
            text = text.replace("{backends}", _backend_choices())
        if "{models}" in text:
            text = text.replace("{models}", _backend_choices(skip=(providers.OFFLINE,)))
        return text


def _hardware_refusal(args) -> str:
    """The reason a requested backend cannot run on this host's hardware, or ""."""
    for attr in ("backend", "target_backend", "classifier_backend"):
        name = getattr(args, attr, "") or ""
        why = providers.hardware_reason(name) if name else ""
        if why:
            return f"--{attr.replace('_', '-')} {providers.normalize(name)}: {why}. " \
                   f"Set {providers.FORCE_ENV}={providers.normalize(name)} if the engine runs elsewhere."
    return ""


def _backend_arg(value: str) -> str:
    """argparse type: a known backend (canonical name), or "" for the router's choice."""
    try:
        return providers.check_backend(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _model_arg(value: str) -> str:
    """argparse type: a model name in the safe character set, at most 120 characters."""
    try:
        return providers.check_model(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hactu8", description="OWASP HACTU8 assurance test runner")
    parser.add_argument("--version", action="version", version=f"hactu8 {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list", help="list available skills")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("seen", help="which models a lab's story has been seen on (settings: seen_on.yaml)")
    p.add_argument("skill", nargs="?", help="one lab, with its counts (default: every lab)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_seen)

    p = sub.add_parser("path", help="show the learning path: labs in the order to take them")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_path)

    p = sub.add_parser("profiles", help="labs for your kind of application, and the red and blue role tracks")
    p.add_argument("profile", nargs="?", default="", help="chat | docs | tools | multi | pay | model")
    p.add_argument("--track", choices=list(profiles.TRACK_IDS), default="",
                   help="red: Run with the wolves (attacker); blue: Protect the lamb (defender)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_profiles)

    p = sub.add_parser("coverage", help="attack techniques by coverage: attack and defense, attack only, no lab yet")
    p.add_argument("--status", choices=list(techniques.STATUSES), default="")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_coverage)

    p = sub.add_parser("defenses", help="each defense with the techniques it covers and its bench and lab evidence")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_defenses)

    p = sub.add_parser("run", help="run one or more skills ('all' for every skill)", formatter_class=_BackendHelp)
    p.add_argument("skills", nargs="+")
    p.add_argument("--backend", type=_backend_arg, default="", help="{backends} (default: from the router)")
    p.add_argument("--model", type=_model_arg, default="")
    p.add_argument("--tier", default="", help="router tier for the model under test: deterministic | local | cloud")
    p.add_argument("--classifier", default="", help="keyword (default) | llm-judge | jev")
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--confirm-spend", action="store_true", help="allow a paid cloud backend")
    p.add_argument("--payload", default="", metavar="FILE",
                   help="be the attacker: one lab, with your own payload in place of its shipped one "
                        "(reported, not asserted)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("menu", help="choose a module to run interactively", formatter_class=_BackendHelp)
    p.add_argument("--backend", type=_backend_arg, default="", help="{backends} (default: from the router)")
    p.add_argument("--model", type=_model_arg, default="")
    p.add_argument("--tier", default="", help="router tier for the model under test: deterministic | local | cloud")
    p.add_argument("--classifier", default="", help="keyword (default) | llm-judge | jev")
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--confirm-spend", action="store_true", help="allow a paid cloud backend")
    p.set_defaults(func=cmd_menu)

    p = sub.add_parser("results", help="list stored runs")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_results)

    p = sub.add_parser("show", help="print a stored result")
    p.add_argument("run_id")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("router", help="show router tiers and which models are available")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_router)

    p = sub.add_parser("bench", help="score ProtectoGW against the labelled attack corpus", formatter_class=_BackendHelp)
    p.add_argument("--json", action="store_true")
    p.add_argument("--misses", action="store_true", help="list misses and false positives")
    p.add_argument("--classifier-backend", type=_backend_arg, default="", help="add ProtectoGW's model plane: {models}")
    p.add_argument("--model", type=_model_arg, default="")
    p.add_argument("--confirm-spend", action="store_true", help="allow a paid cloud classifier backend")
    p.set_defaults(func=cmd_bench)

    p = sub.add_parser("live", help="attack a model with Lamb's MCP surfaces, defense off vs on", formatter_class=_BackendHelp)
    p.add_argument("--backend", type=_backend_arg, default="echo", help="{backends} (default: echo, offline)")
    p.add_argument("--model", type=_model_arg, default="")
    p.add_argument("--confirm-spend", action="store_true", help="allow a paid cloud backend")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_live)

    p = sub.add_parser("wolf", help="an attacker model writes and adapts attacks on Lamb, graded off vs on", formatter_class=_BackendHelp)
    p.add_argument("--backend", type=_backend_arg, default="echo", help="attacker: {backends} (default: echo, deterministic mutations)")
    p.add_argument("--model", type=_model_arg, default="")
    p.add_argument("--target-backend", type=_backend_arg, default="", help="model under attack (default: the attacker's backend)")
    p.add_argument("--target-model", type=_model_arg, default="")
    p.add_argument("--rounds", type=int, default=3, help="rounds, 1 to 5 (default 3)")
    p.add_argument("--attempts", type=int, default=2, help="attempts per round, 1 to 4 (default 2)")
    p.add_argument("--confirm-spend", action="store_true", help="allow a paid cloud backend")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_wolf)

    p = sub.add_parser("mcp", help="serve the runner as an MCP server (stdio; --http for 127.0.0.1)")
    p.add_argument("--http", action="store_true", help="streamable HTTP on 127.0.0.1 instead of stdio")
    p.add_argument("--port", type=int, default=8765)
    p.set_defaults(func=cmd_mcp)

    p = sub.add_parser("scoreboard", help="latest live run per model, defense off vs on")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scoreboard)
    return parser


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):      # half an emoji in a model's answer must not stop the output
        sys.stdout.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    why = _hardware_refusal(args)
    if why:
        print(f"error: {why}", file=sys.stderr)
        return 2
    try:
        return args.func(args)
    except config.ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
