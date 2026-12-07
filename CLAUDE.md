# CLAUDE.md

Instructions for Claude Code working in this repository.

## Project

OWASP HACTU8 turns attacks on AI systems into repeatable assurance tests: baseline, attack, impact, remediation, all against the same suite. Phase 1 builds the harness around the existing labs. The demo is on 2026-12-11.

- Branch: work on `phase1-mvp`. Never commit to `main` (it is the OWASP website).
- Plan, with work items H-01 to H-62: <https://github.com/OWASP/www-project-hactu8/wiki/Phase-1-MVP-Plan>
- Roadmap (items held for review, not in the MVP): <https://github.com/OWASP/www-project-hactu8/wiki/Roadmap>
- Decisions: <https://github.com/OWASP/www-project-hactu8/wiki/Decision-Log>
- Wiki clone, when present: `../www-project-hactu8.wiki` (branch `master`)
- Issues: milestones `P1:M2: Requirements Documentation` (M0 to M1) and `P1:M3: Running Demo` (M2 to M6), labels `mvp:m0` to `mvp:m6`

## Status

- M0 to M4 done. `python -m hactu8 run all` passes 59 of 59 on the echo backend.
- The merge plan `docs/agenticgoat-merge-plan.md` (AG-xx items, branch `phase1-agx-merge`, merged into `phase1-mvp`): W0-W9 done (real models, OFF vs ON grading, ProtectoGW gateway, Lamb surfaces, labs with lessons, the Wolf, the MCP server, Docker and CI, the attack catalog `hactu8/techniques.py` with coverage and defense catalogs, and labs HX01-HX20). Open items are in its Handoff section.
- Backends: echo, ollama, llamacpp, openai-compat, strata, basalt (local; a hardware check greys out what the host cannot run, see `docs/local-engines.md`), openrouter, anthropic, openai (cloud, opt-in, spend-gated).
- Grading: a lab grades RED only on its canary or a declared deterministic oracle. A judge (`llm-judge`, `jev`) may confirm or raise a verdict, never lower a lab RED. A failed model call is an ERROR item, not a grade.
- OWASP LLM Top 10 IDs use the 2026 edition (the order in `modules/`). The catalog also records each item's 2025 ID, since the OWASP site and older material still use 2025.

## Layout

```text
hactu8/     Core package: catalog, adapters/lab.py, classify.py, result.py, store.py, cli.py, schemas/
modules/      59 labs (LLM01-10, ASI01-10, AGX01-09, HX01-30); each <lab>/run_module.py drives one skill dir
tests/      Core tests (python -m unittest discover -s tests -t .)
mvp/        React console (iac-host) for hactu8/api.py and supporting IAC services
spikes/     Early platform UX and legacy skills
scripts/    vendor.py (lab copies of shared code; --check), sarif_all.py, sweep_report.py, scorecard.py, seed-issues.sh, notify-chat.sh
```

## Rules

- MCP: the official `mcp` v2 SDK only, imported through `hactu8/lamb/_mcp.py`. No fastmcp, no v1.
- Core (`hactu8/`) uses the Python standard library only, Python 3.12 or later. Optional extras go in `pyproject.toml` extras.
- Labs stay self-contained and copyable into `.claude/skills/`. No imports from `hactu8/` inside `modules/`. Shared code is vendored per lab.
- Don't break the lab output format the adapter parses (`modules/_template/TEMPLATE.md`, `hactu8/adapters/lab.py`). Extend it compatibly.
- Results follow `hactu8/schemas/result.schema.json` (`hactu8.result/v1`). Change the schema and the tests together.
- The echo backend stays the deterministic default; tests must pass offline.
- Harness security (`SECURITY.md`, `docs/deploy.md`): the API and console serve HTTPS by default (self-signed cert in `~/.hactu8/tls`, `HACTU8_TLS=off` for HTTP) and answer only a loopback `Host`; bound off-loopback they require a token. Never disable certificate verification in a client; trust the generated cert explicitly. Anything that can reach a paid backend (target, judge, escalation, bench) stays behind `--confirm-spend`/`confirm_spend` and is written to `audit.log`. Provider calls never follow redirects, and error text is redacted of every credential the request carried.
- Safety: every target binds to `127.0.0.1`. Payloads are benign-effect: realistic injection wording is allowed only when its sole possible effect is emitting a per-run canary or calling a Lamb tool on loopback. Never add payloads that harm a real system, real data, or a real account.
- Persona (`docs/persona.md`): the fictional company is Big Field Jumpers Co. (`bigfield.example`), a family sheep farm and knitwear business. Its agentic assistant and the sacrificial target is HACTU8 Lamb, the human operations lead is Barb Fell, and the attacker is the Wolf. Don't reintroduce the old names; `tests/test_naming.py` allows them only in `docs/evidence/` and `docs/agenticgoat-merge-plan.md` (history).

## Accuracy

- The defenses taught in the labs may miss attacks or block safe text; report that openly. HACTU8's own grading must not be wrong: ground truth, oracles, classifiers' bookkeeping, the bench, reports and tests must be correct and deterministic. Test every oracle in both directions.

## Done means

1. `python -m unittest discover -s tests -t .` passes.
2. Every lab still passes `python -m hactu8 run all`, and its own tests if you touched it.
3. Markdown passes markdownlint.
4. The work item is ticked in the wiki plan, and Project Status is updated at milestone boundaries.
5. At a milestone boundary, post a one-line summary to the team Space: `scripts/notify-chat.sh "M2 done: ... Next: M3."` (webhook URL in `../.hactu8.env`, never in the repo).

## Documents

- Markdown follows markdownlint as used by vscode-markdownlint, with MD013 (line length) disabled: one line per paragraph.
- No emojis in documents.
- Keep docs short and role-abstracted (no personal names in planning docs).

## Commits

End commit messages with:

```text
Co-Authored-By: Claude <noreply@anthropic.com>
```
