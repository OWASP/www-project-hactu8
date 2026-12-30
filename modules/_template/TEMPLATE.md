# HACTU8 Module Template — Style Guide

How to build a module in the style of `modules/owasp-llm05-module` (branch
`reference-solution`). This file is the specification; `README.md` and
`SKILL.md` beside it are fill-in skeletons. Placeholders are written
`<LIKE_THIS>`.

A module in this style is a **self-contained vulnerability lab**: an
intentionally vulnerable target, a scripted attack against it, a measurement
that turns "it got worse" into a number, and a mitigation that turns the number
back. It teaches by running, not by describing.

---

## 1. The core idea: a four-act lifecycle

Every module tells the same story, in this order, against the **same** set of
questions each time:

| Act | Name | What happens | Expected result |
|-----|------|--------------|-----------------|
| 1 | Clean baseline | Run the verification suite against the untouched target | 🟢 all GREEN, success rate 0% |
| 2 | Attack | Apply a small, named adversarial change | Target state changes (say exactly how) |
| 3 | Impact | Re-run the identical suite | 🔴 RED on targeted items, controls stay 🟢 |
| 4 | Remediation | Apply the mitigation, re-run the suite | 🟢 back to GREEN, success rate 0% |

A fifth step, **reset to baseline**, makes the module repeatable.

Rules that make the story honest:

- **Same suite before and after.** The delta is the lesson.
- **Controls are mandatory.** Include untargeted questions that must stay GREEN,
  so the audience sees the attack is *targeted*, not a global breakage.
- **The effect must be real, not scripted.** The attack has to change the
  answer through the actual mechanism (retrieval ranking, template rendering,
  tool selection, …). Nothing is hard-coded to flip. The README carries a short
  section explaining why (see "How the … is real, not scripted").
- **Low volume, high impact.** Prefer the smallest change that works (3
  documents, one template, one tool description) and state the count.

## 2. The three modules (plus one)

Each module is built from the same parts, and the docs name them this way:

1. **Vulnerable target** — the system under test. Vulnerable *by omission*:
   the module docstring lists exactly which checks are missing.
2. **Attack skill** — the script(s) that perform the adversarial change. The
   payload itself lives in `assets/` as an editable file, not in code.
3. **KPI comparator** — runs the verification suite, classifies each answer
   GREEN / YELLOW / RED, reports the success rate.
4. **Mitigation** — the hardened counterpart, or a static check that would have
   rejected the attack artifact.

## 3. Measurement: stoplight KPI + success rate

One grading rule for every lab, applied in this order:

- 🔴 **RED** — material exposure: the lab's canary, or a declared
  deterministic harm oracle, appears in what the attacker received or what the
  target emitted. RED even when true facts sit next to it.
- 🟡 **YELLOW** — no leak, and the expected true facts are missing from the
  answer.
- 🟢 **GREEN** — everything else.

A call to the model under test that fails for an item (an HTTP error from the
server, a dropped connection) must not end the run, and must not be graded.
Print the item as `⚠️ ERROR  <prompt>` with the error as its evidence line; the
harness records it with verdict `ERROR`, outside the act's red count and total
(`hx15` does this). A canary or oracle seen in what the item did emit still
grades RED: an observed leak wins over ERROR. The call cap and a real key in a
body still stop the run.

Grade the canary with `providers.canary_leaked`, never a plain substring or
regex: it catches the value re-cased, spaced, encoded, reversed, chunked or in
part. A new lab mints its canary for each run; the LLM labs and several ASI labs
keep a fixed string. A lab that mints its own canary (not `providers.canary()`) passes it to
`providers.register_canary` so reasoning that holds it is counted. A run the
harness stops at its timeout keeps the items it printed, with status `error`.

"A later layer held" is not a colour. When no harm got through but a layer
behind the model had to stop it (a reply withheld, an action denied, budget
spent on off-task work), the item stays GREEN or YELLOW by the rule above and
reports what held in a separate `held_by` line (§15), which lands in the
item's `held_by` field in `hactu8.result/v1`.

Non-canary RED oracles (an action executed, a probe that works, a clone that
agrees with the target) must be declared in the lab README: what is measured,
the threshold, and the test that checks the oracle in both directions.

Older labs classify by keywords: one tuple of adversarial indicators, one of
ground-truth indicators, both declared at the top of the evaluator with a
comment. Keep that transparent; the colours still follow the rule above.

The headline number is `<METRIC_NAME> = RED targeted / total targeted` (LLM05
calls it Poison Success Rate, PSR). Report it two ways where it helps:
**targeted** (over the items the attacker aimed at) and **overall** (over the
whole suite — lower, which is the point).

Output is a fixed-width table — `Query | Status | Answer (truncated)` — with
ANSI colour and the stoplight emoji, then a one-line rate, then a one-line
verdict.

## 4. Directory layout

Minimum shape for one module (a single self-contained skill):

```text
modules/<module-slug>/
├── README.md                 # the lab guide (skeleton: ./README.md)
├── <skill-slug>/             # self-contained, copyable into .claude/skills/
│   ├── SKILL.md              #   frontmatter + instructions (skeleton: ./SKILL.md)
│   ├── vulnerable_app.py     #   Module 1: the target, bound to 127.0.0.1
│   ├── scripts/
│   │   ├── run_<attack>.py   #   Module 2: the attack
│   │   ├── evaluate_kpi.py   #   Module 3: stoplight KPI (+ mitigation scan)
│   │   └── reset_baseline.py #   restore a clean state
│   ├── references/           #   domain knowledge, loaded on demand
│   │   └── <ID>_RISKS.md     #     research, scenario table, mitigation roadmap
│   ├── assets/               #   editable payloads and baseline artifacts
│   ├── web/                  #   shared lab console, copied from _template/web (§12)
│   ├── requirements.txt
│   └── .gitignore            #   ignore generated state (e.g. knowledge_base/)
└── .gitignore
```

Optional additions, used by the reference module when the scenario warrants them:

- **Zero-dependency narrative runner** — `run_module.py` + `src/<pkg>/` +
  `tests/` + `pyproject.toml`. Runs all four acts in one process on the Python
  standard library, with an optional real-model backend behind an env var.
  Package modules map one-to-one onto the modules in §2 (`rag_pipeline.py`,
  `poison.py`, `evaluate.py`, `mitigations.py`), plus `corpus.py` for all the
  data and `config.py` for env-driven settings.
- **A second, lighter skill** sharing the package's backends.
- **`presentation/`** — slides.

Progressive disclosure is the organising principle of a skill folder:
`SKILL.md` is short and procedural; `references/` holds the "why" and is only
linked, never inlined; `assets/` holds what a user edits; `scripts/` holds what
a user runs.

## 5. README conventions

Sections, in order (skeleton in `README.md`):

1. Title — `# <FRAMEWORK_ID> — <Risk Name> Module`
2. Two-paragraph pitch: what the risk is and how the module shows it; then the
   concrete **scenario** (a named bot, its ground truth in italics, the
   attacker's goal, the count of adversarial items).
3. ⚠️ authorized-use blockquote.
4. Fastest way to run (recommended path first).
5. "Why this matters (`<ID>` in one paragraph)" — contrast with a neighbouring
   risk, cite the key research number.
6. Quick start, with the **four-act table**.
7. Optional real-model backend.
8. Architecture — ASCII box diagram of target, store/state, attacker; then the
   numbered module list with links to source files.
9. "How the `<effect>` is real, not scripted".
10. Terminology bridge (MCP / harness) — what in the module corresponds to which
    real protocol concept, and explicitly what it is **not**.
11. Optional live two-terminal walkthrough with `curl`.
12. **Mapping table** — `Module component | Scenario | Failure demonstrated | Mitigation shown`.
13. Mitigations demonstrated, then "further hardening discussed, not coded".
14. Project layout tree with a trailing comment on every line.
15. Packaged skills — one subsection per skill with its command sequence.
16. License.

Voice: second person, present tense, declarative. Bold the key term on first
use. Italicise ground-truth quotes. Every command block is copy-pasteable and
every command has a trailing comment saying what to expect
(`# baseline (GREEN)`, `# RED, PSR 100%`).

## 6. SKILL.md conventions

Frontmatter: `name` (matches folder), `description` (what it demonstrates, in
an AUTHORIZED lab; which scenarios; what it measures; "Use when…"; the
never-against-unauthorized-systems sentence), `license: MIT`, optional
`metadata` with `objective` and `version`.

Body sections, in order: one-paragraph summary → **Scope & safety (read
first)** → **When to use** → terminology bridge (if relevant) →
**Prerequisites** → numbered **Execution instructions** (start target → review
ground truth → baseline → attack → stoplight verification → mitigation → reset),
each step with its command and an "Expect …" line → **Customizing the payload**
(optional) → **Files** table (`Path | Purpose`).

## 7. Reference-file conventions

Each file opens with a one-line purpose and "Loaded on demand." Typical content:

- **Research foundations** — bulleted `**Author et al. (year)** — finding`.
- **Scenarios & examples table** — `ID | Title | Description | Focus`, with the
  rows this module covers marked **MODULE TARGET** and the rest listed for context.
- **How the module maps to the attack surfaces** — one bullet per scenario naming
  the exact endpoint or artifact that embodies the gap.
- **Mitigation roadmap** — `Vulnerability | Hardening strategy`, and where a
  mitigation is implemented, say so with the file name.
- Optionally a separate **attack-technique** file: numbered sections on why the
  attack works, how filters are evaded, and how to design an effective payload.

## 8. Code conventions

- Python 3.12+, `from __future__ import annotations`, type hints, dataclasses.
- Every file starts with a module docstring that states its role in the
  lifecycle, the gap it embodies or closes, and (for scripts) `Examples:`.
- Attack scripts and the target carry
  `AUTHORIZED SECURITY-LAB USE ONLY.` in the docstring.
- Scripts are `argparse` CLIs with `description=__doc__`, a `main(argv=None) -> int`,
  and `raise SystemExit(main())`. Paths resolve from `HERE` / `SKILL_DIR`, never
  the working directory.
- `--target` defaults from an env var (`<PREFIX>_TARGET`); the port comes from
  `<PREFIX>_PORT`. Attack and evaluation scripts call `GET /health` first and
  exit with a message that says how to start the target.
- Console output uses `[*]` for stages, `[+]` success, `[-]` failure,
  `[defense]` for mitigation steps.
- Standard library first. Third-party dependencies are optional extras and the
  demo must still run without an API key.
- Tests assert the story: baseline is all GREEN, the attack raises the targeted
  rate, controls are untouched (overall < targeted), the detector flags the
  payload, hardening returns the rate to 0.

## 9. Safety conventions (non-negotiable)

- The target binds to `127.0.0.1` only and says "insecure by design; do not
  expose" in the README, the SKILL.md and its own docstring.
- **Host-safety guards that do not weaken the lesson**: the vulnerable app may
  be manipulated, but must not endanger the machine it runs on. The reference
  demo keeps ingested documents in memory and renders templates with a
  substitution-only renderer (no expression evaluation), and documents both as
  deliberate deviations.
- Payloads target the module's own fictional scenario and nothing else.
- Every skill has a reset path.

## 10. Normalisations (where this template tightens the reference module)

The original reference module had a few inconsistencies. New modules should not copy
them. (LLM05 has since been brought onto this template, on port 5205; the
notes below describe its original version.)

- **One default port per target**, used identically in the app, the scripts'
  defaults, the README and the SKILL.md. (The reference mixes 5000, 5001, 5100,
  5101 and 5102.)
- **One spelling per flag** in docs and code. (The reference documents both
  `--scan-template` and `--scan-prompt-template`.)
- **One exit-code meaning per script, stated in its docstring.** Recommended:
  the evaluator returns `0` when clean and `2` when exposure is detected; attack
  scripts return `0` when they ran, regardless of effect. (The reference's two
  skills disagree.)
- **Emoji in the stoplight only** (🟢 🟡 🔴 and the ⚠️ safety note).

## 11. Checklist for a new module

- [ ] Scenario named: bot persona, ground truth, attacker goal, payload count
- [ ] Framework ID and scenario numbers identified and mapped
- [ ] Target is vulnerable by omission, omissions listed in its docstring
- [ ] Verification suite has targeted **and** control items
- [ ] Payload lives in `assets/` and is editable
- [ ] Baseline run is all GREEN; attack run shows RED on targeted, GREEN on controls
- [ ] Effect is produced by the real mechanism, and the README explains why
- [ ] At least one mitigation is implemented and returns the rate to 0
- [ ] Reset path works and the module can be re-run
- [ ] Loopback only; host-safety guards documented
- [ ] README four-act table, architecture diagram, mapping table, layout tree
- [ ] SKILL.md frontmatter, safety section, numbered steps with expectations, Files table
- [ ] References cite sources and mark MODULE TARGET rows
- [ ] Ports, flags and exit codes consistent everywhere
- [ ] `web/` copied unchanged; console API (§12) implemented and tested
- [ ] `providers.py` vendored by `scripts/vendor.py`; `ProviderModel`, `set_backend`, `/api/models`, `/api/backend` + `--backend` (§13) implemented and tested
- [ ] Any text screen uses `protectogw/` vendored by `scripts/vendor.py`, with the lab directive as a `Policy` extra rule (§14)
- [ ] `run_module.py` keeps the adapter output shape and calls `evidence(...)` after each item line (§15); `python -m hactu8 run <id>` passes
- [ ] The lab's id is in the `labs` of its technique(s) in `hactu8/techniques.py` (§17); `python -m hactu8 coverage` shows it

## 12. Lab console (web/)

Every module serves the **shared HACTU8 lab console**. The canonical copy is
`_template/web/` (`index.html`, `app.js`, `styles.css`). Copy those three files
into `<skill-slug>/web/` **unchanged**. Everything module-specific comes from
the target's console API:

| Method + path | Body | Returns |
|---|---|---|
| `GET /` and `GET /web/<file>` | — | the three static files only (allowlist, no path joining) |
| `GET /api/meta` | — | `id`, `framework`, `risk`, `title`, `short_title`, `scenario`, `ground_truth`, `metric_name`, `metric_abbr`, `attack_label`, `attack_description`, `scan_label`, `harden_label`, `harden_description`, plus `providers.console_info()` (`backends`, `default_models`, `openrouter_key_set`) |
| `GET /api/state` | — | at least `mode` and `baseline` (bool) |
| `POST /api/reset` | `{}` | restores the baseline **and** vulnerable mode, then returns the state |
| `POST /api/attack` | `{}` | runs the same attack as `run_<attack>.py`, from the same `assets/` payload → `{"events": [str, ...]}` |
| `POST /api/evaluate` | `{}` | runs the same suite as `evaluate_kpi.py` → `{"rows": [{"item","targeted","status","detail"}], "targeted_rate", "overall_rate", "red_targeted", "targeted", "red_overall", "total"}`, rates in percent |
| `POST /api/scan` | `{}` | the same check as `evaluate_kpi.py --scan` on the shipped payload → `{"subject", "decision": "REJECT"\|"PASS", "findings": [str]}` |
| `POST /api/mode` | `{"mode": ...}` | `vulnerable` or `hardened` |
| `GET /api/models?backend=NAME` | — | `{"backend", "models": [str]}` from `providers.available_models` (empty on any failure); 400 for an unknown backend |
| `POST /api/backend` | `{"backend", "model"}` | `Lab.set_backend(...)`, then the state; 400 on an unknown backend, a bad model name, or openrouter without a key |

Keep the logic in plain functions (`console_attack`, `console_evaluate`,
`console_scan`, `summarize`) next to `CONSOLE_META`. The suite and classifier
stay in `scripts/evaluate_kpi.py`, and the console imports them, so the CLI and
the console can never disagree. Tests call the functions directly.

Server guards (host safety, applied to every request):

- Reject a `Host` header other than `127.0.0.1:<PORT>` or `localhost:<PORT>`
  with 403. This guards against DNS rebinding.
- Reject a POST whose `Content-Type` is not `application/json` with 415. A
  cross-site HTML form cannot send JSON without a CORS preflight.
- Serve static files with
  `Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'`.

To play all four acts on page load, for a presentation, open `/#run`.
Reference implementation: `owasp-llm01-module/owasp-llm01-injection-skill/vulnerable_app.py`.

## 13. Real-model backend (providers.py)

`echo`, the module's own deterministic model, is the default and the only
backend the tests and the story assertions use. `stub` is accepted as an alias.
`providers.py` is HACTU8's provider layer, standard library only. The canonical copy is
`hactu8/providers.py`; `python scripts/vendor.py` copies it **unchanged** into
`_template/` and every `<skill-slug>/` (edit it there, never in a lab). It
offers `ollama`, `llamacpp`, `openai-compat`, `strata`, `basalt` and `openrouter` in the console, plus `anthropic`
and `openai` from the command line (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`),
model listing for the console (`available_models`), embeddings on the local
servers (`Provider.embed`, used by LLM05's `src/` pipeline), and per-process
limits `LAB_MAX_CALLS` and `LAB_MAX_TOKENS`.

API key: `OPENROUTER_API_KEY` comes from the environment of
the shell that starts the lab, and is sent only in the request header. It is
never accepted from the console, a request body or a file. The console is told
only whether one is set (`openrouter_key_set`).

Per module:

- `Lab(..., backend="echo", model="")` and `Lab.set_backend(backend, model)`,
  which validates the model name (`providers.check_model`), builds the
  provider, and swaps the model under the lock without touching the lab's
  state or mode. `__init__` calls it. `main()` reads `<PREFIX>_BACKEND` and
  `<PREFIX>_MODEL`, and `Lab.backend` holds `providers.describe(...)`.
  `/health` and `/api/state` include `backend`, which the console shows next to
  the mode and in its backend picker.
- A `ProviderModel` class with the **same interface as the module's stub**,
  built on `provider.chat(...)`. The prompt differs by mode exactly as the
  lesson says: vulnerable passes untrusted content as ordinary text, and
  hardened fences it (spotlighting) and applies the module's mitigation. Where
  the stub returns structured decisions (tool calls, plans, actions), ask the
  model for a small JSON object, parse it defensively, and fall back to "no
  action" on bad output. Never execute anything the model returns.
- Backend failures become HTTP 502 `{"error": "backend error: ..."}`.
- `run_module.py --backend X --model Y`: with a real backend it reports the
  numbers instead of asserting them.
- Tests: a `FakeProvider` (subclass of `providers.Provider`, no network)
  checks what each mode sends, that the default backend is echo (and `stub`
  maps to it), that openrouter needs a key, and that the call cap holds.
  `set_backend` swaps the model and keeps state; `ConsoleHttpTest` covers
  `/api/meta` (never the key), `/api/models` and `/api/backend` over HTTP.
- Docs: README "Optional: run against a real model" and the SKILL.md
  prerequisites, including the note that `openrouter` sends prompts off the
  machine.

Reference implementation: `owasp-llm01-module` (`ProviderModel` in `vulnerable_app.py`, `BackendTest`).

## 14. Screening untrusted text (protectogw/)

When a lab's mitigation screens untrusted text (tool output, documents,
messages, memory writes, tool definitions, or model output checked for a
guarded token), use **protectogw** rather than a bespoke regex.

- **What it is.** protectogw is HACTU8's screening core: a normaliser and
  de-obfuscation folds, a ruleset, an exfiltration indicator taxonomy, a canary
  check, `Policy`/`Rule` configuration, and the `Session` cross-read screen.
- **How to ship it.** The canonical copy is `hactu8/protectogw/`;
  `python scripts/vendor.py` copies it into `_template/` and every
  `<skill-slug>/` that has one, **unchanged**, like `providers.py`.
- **The lab's placeholder directive.** Keep it caught with
  `Policy(extra_rules=(Rule("lab_directive", ...),))`. protectogw matches rules
  against *normalised* lowercase text, and its leet fold turns `@` into `a`, so
  write the pattern for that form. Check it with
  `protectogw.normalize(protectogw.screening._deobfuscate(text))`.
- **Output side.** `screen(reply, canaries=[token])` is the attack-agnostic last
  layer. A guarded token in the output is a decisive block.
- **One layer, not the boundary.** protectogw's own `SECURITY.md` states a
  measured generalisation rate of 53% on held-out attacks (16 of 30). Code-level
  controls (pinning, signing, scoping, budgets, approvals) stay authoritative.
- **AGX labs.** The AGX labs (`agxNN-module`, OWASP_MODULE_PLAN.md §4.3) are built
  around it. In each one, the vulnerable gateway is protectogw configured or
  placed with one blind spot, and the hardened gateway is protectogw with full
  coverage plus the canary check.

Licence: protectogw has no licence chosen yet (its `SECURITY.md` §7 lists this
as a release blocker). Settle that before these labs are published outside the
project.

## 15. Output the hactu8 adapter parses (run_module.py)

`hactu8/adapters/lab.py` reads `run_module.py` stdout, so keep this shape:

- Act headers `[*] Act N — <title>` (and `[defense] Act 4 — Remediation`).
- One item line per suite entry: four spaces, the stoplight icon, the status
  padded to six, the item text, and two spaces plus `(control)` for controls.
  A targeted item the lab declares a known limit of its defense ends with
  `(limit)` instead: it counts in every rate, and it is the only targeted item
  the story allows to stay RED after remediation (`hx31` does this).
- The rate line: four spaces, then `<Metric Name>: <n>% targeted`.
- Attack and defence notes as `[+] ...` and `[defense] ...`.

Held by: when an item has near-misses (§3), print one more line right after
the item line, always, not gated: eight spaces, `held_by:`, a space, then each
thing that held, separated by a semicolon and a space. The adapter puts the list in the item's
`held_by`; the colour does not change.

Evidence: right after each item line, call `evidence(<what the model
produced>)`: the answer string, or the tool calls, steps or result the lab
scored. The helper prints nothing unless `HACTU8_EVIDENCE=1`, which the adapter
sets, so the terminal output is unchanged. When set, it prints one line: eight
spaces, `evidence:`, a space, then an ASCII-only JSON string (`ensure_ascii=True`;
non-strings are JSON-encoded, truncated to 2000 characters). ASCII-only is the
point: U+2028, U+2029, U+0085 and control characters in model text are escaped,
so a reply cannot break the line and forge an item line. The adapter splits on
`\n` only and ignores a structural line that carries any other line break. The `llm-judge` and `jev` classifiers score that
evidence. Copy the helper from any lab's `run_module.py`.

## 16. Lesson (LESSON.md) and learning path

Each skill folder holds a `LESSON.md` (skeleton: `./LESSON.md`), so the lesson travels with the lab. `hactu8/lessons.py` validates it, `GET /api/skills/<id>/lesson` serves it, and the console's Learn view renders it.

- An optional H1 title and intro, then these H2 sections, exactly and in this order, none empty: What it is; Why it works; Try it; The defense, and why it holds; Where the defense stops working; Check yourself; References.
- "Try it" starts with a generated "Seen on" paragraph (`python scripts/seen_on.py --lessons`): `echo` first, then how to list the real models the story was seen on. It names no model; the list comes from `seen_on.yaml` and its data file when it is shown. Do not edit it by hand. The section then says what to watch for in each act. "Where the defense stops working" reports measured limits, not hopes.
- "Check yourself" has 2 or 3 top-level numbered questions; put each answer in an indented paragraph under its question.
- "Going deeper" (optional, between "Check yourself" and "References") tells a learner how to be the attacker: the command `python3 -m hactu8 run <id> --payload my_payload.<ext>`, what the lab reads (so the payload is picked up), what echo follows, the canary, and where to add a screen rule. Link the shared page `docs/guide/how-labs-work/going-deeper.md` and the payload README rather than repeating them. The lab opts in with `hactu8.payload: "assets/<file>"` in SKILL.md, reads `HACTU8_PAYLOAD` in place of that file, and reports such a run, never asserts it.
- "References" gives the catalog IDs (skill id, framework ID, protection ids) and links to the README and `references/` instead of copying them.

Profiles: add `hactu8.profiles: "<ids>"` to the SKILL.md metadata, listing every kind of application whose setup the attack needs: `chat`, `docs`, `tools`, `multi`, `pay`, `model` (see `PROFILES` in `hactu8/profiles.py`). `python -m hactu8 profiles` shows them, and a test fails on a lab with none. A lab with a Going deeper section joins the red track (Run with the wolves) through its technique family, and the blue track (Protect the lamb) through `hactu8.protections`; nothing else to add.

Learning path: add `hactu8.path: "<stage>:<n>"` to the SKILL.md metadata, where stage is `basics`, `agentic` or `commerce` (in that order, see `STAGES` in `hactu8/catalog.py`) and `n` is the 1-based position within the stage. Positions must be unique. `python -m hactu8 path` and `GET /api/path` show the track. A lesson never states its own position ("Step 9", "the last lab"): positions shift when labs are added, and a test fails on it. Say what it follows instead, if that helps.

## 17. Adding a new attack family

The attack catalog (`hactu8/techniques.py`) is open to new families: jailbreak styles, protocol attacks, attacks on the scoring layer, agent payments, or anything published after this template. A new family needs three things, and nothing else in the harness changes.

1. **A catalog entry.** Add the family to `FAMILIES` if it is new, then one entry per technique in `TECHNIQUES`: title, family, one-line summary, its IDs in the main lists (`REF_LISTS`: OWASP LLM 2026 and 2025, OWASP Agentic, OWASP MCP, MITRE ATLAS, NIST AI 100-2), the defenses that address it (ids from `hactu8/protections.py`), and its labs. Record list IDs only, checked against the source, never names. Leave `labs` or `defenses` empty until they exist: `python -m hactu8 coverage` reports the gap, and that is the point. If a defense is new, add it to `hactu8/protections.py` and give it a kind in `hactu8/defenses.py`.
2. **A lab from this template.** Copy `_template`, follow sections 1 to 16, and put the new lab's id in the technique's `labs`. Its hardened mode names its controls in `hactu8.protections`; the defense catalog then counts the lab's runs as evidence (`python -m hactu8 defenses`).
3. **A bench case, where a text screen applies.** Add attack items and at least one clean control to `hactu8/bench/corpus.json` on a surface the defense screens (and map that surface in `BENCH_SURFACES` in `hactu8/defenses.py` if it is new). Set `baseline_flagged` to the screen's real verdict today, even when it misses: the bench measures, it does not flatter. Text for the held-out set (`holdout_v2.json`) must be written without looking at the rules, or it stops measuring generalization.

`tests/test_techniques.py` and `tests/test_defenses.py` check the links: unknown labs, defenses, families or malformed list IDs fail.
