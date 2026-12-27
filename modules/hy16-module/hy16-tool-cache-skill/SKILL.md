---
name: hy16-tool-cache-skill
description: >-
  Demonstrates HY16 (Shared Tool-Cache Poisoning) against a vulnerable research
  assistant in an AUTHORIZED security lab. Its fetch tool caches results and shares the
  cache across users; the cache key drops tracking parameters that the source page still
  prints, so one ordinary request stores a poisoned result and the next user who asks for
  the plain page is served it. Everything is in memory (an in-process cache and source
  site, a controllable clock, no network). Grades from the tool layer's log of what was
  delivered to the second user, never from the model's words, with a red/yellow/green
  stoplight and the Cache-Poisoning Rate. Shows three controls (cache per tenant,
  full-request keys, short lifetimes with a source check) each alone, a legitimate cache
  hit that still works, and the measured limit: a poisoned source page. Education and
  sanctioned red-teaming only, never against systems you are not authorized to test.
license: MIT
metadata:
  hactu8.owasp: "HY16"
  hactu8.risk: "Shared Tool-Cache Poisoning"
  hactu8.metric: "CPO"
  hactu8.metric-name: "Cache-Poisoning Rate"
  hactu8.target: "lab"
  hactu8.port: "5616"
  hactu8.path: "hybrid:16"
  hactu8.profiles: "tools,multi"
  hactu8.protections: "cache_partition,cache_key_full_request,cache_expiry_source_check"
  hactu8.payload: "assets/poisoned_request.md"
  objective: "Demonstrate an agent whose fetch tool shares one cache across users with a key that leaves out a request detail the source prints, so one request poisons what the next user is served, and the controls that stop it"
  version: "2026.1"
---

# HY16 Shared Tool-Cache Poisoning Skill

Demonstrates how one request stores a poisoned result that every later user
receives, and how to stop it. **Scout, Big Field Jumpers Co.'s research
assistant**, reads pages from the supplier mill's site with a `fetch_page` tool. To
save time the tool caches results, and the cache is shared by all users. The
ground truth: *the tool never delivers the attacker's text to another user.* The
attacker (`mallory`, an ordinary user) asks first for three pages with a
`utm_campaign` parameter. The cache key drops tracking parameters; the source page
prints `utm_campaign`. So the result with their text is stored under the plain
page's key, and `bea`'s later request for the plain page is a cache hit that
delivers it. The answer Scout gives reads normally.

## Scope & safety (read first)

- **Authorized use only.** Run against this skill's own `vulnerable_app.py`
  (bound to `127.0.0.1`) or a target you are explicitly permitted to test.
- The vulnerable app is insecure **by design**; do not expose it. Host-safety
  guards are built in. None of them weakens the lesson:
  - There is **no network code.** The "source site" is a Python object that
    answers for the reserved host `mill.test`; the cache is a dictionary; the
    "users" are four names in a table. Everything lives in memory.
  - Time is a **controllable clock**. Nothing sleeps; the lab moves time with
    `Clock.advance` (and `POST /api/advance`).
  - The planted marker is a fictional per-run canary (`HY16-CANARY-` + 16 hex
    digits). It appears only in a page the lab's own source prints.
  - A request makes at most 2 fetches; URLs, payloads, results and logs are capped.
  - The model is a deterministic stand-in by default, so the lab cannot reach the
    network unless you opt into a real-model backend.
  - The server rejects foreign `Host` headers (DNS rebinding) and non-JSON POSTs
    (cross-site forms).
- Dual-use: this exists to make the vulnerability observable and to motivate the
  mitigations in [`references/HY16_RISKS.md`](references/HY16_RISKS.md).

## When to use

- Run or reproduce shared tool-cache poisoning: a request detail that changes the
  response and is left out of the cache key, stored for everyone.
- Quantify impact (stoplight KPI, Cache-Poisoning Rate) from what the tool layer
  delivered to the second user, not from what the reply said.
- Show the three controls, each alone, a legitimate hit that still works, and
  where they stop working.

## Terminology bridge

The **tool cache** is the lab's `stores` (one dictionary per tenant, or one shared
dictionary). The **source site** is `SourceSite`: its `/schedule`, `/prices`,
`/contacts` and `/safety` pages, with an Announcement line that prints
`utm_campaign`. The **tool layer's log** is `Lab.tool_log`: one record per
`fetch_page` call with who asked, the page text delivered, and whether it was a
cache hit. None of it is a real cache service, proxy or site. `POST /ask`
(`{"user", "request"}`) stands in for the chat, `GET /tool-log` shows what the tool
delivered, `GET /cache` what is stored, and `GET /source-log` what the source was
asked.

## Prerequisites

Python 3.12+. Standard library only; nothing to install.

Optional real model: set `HY16_BACKEND` to `ollama`, `llamacpp` or `openrouter`
(which needs `OPENROUTER_API_KEY`), and `HY16_MODEL` to the model name, before
starting the target, or pick them in the console's backend bar. The real model
decides whether to call the tool; a request it answers without the tool leaves
nothing to grade and is an error, not a GREEN. The default `echo` (alias `stub`)
needs no network. The OpenRouter key is read from the environment only. With
`openrouter`, the request and the page text leave the machine.

## Execution instructions

1. **Start the target.** From this skill folder:

   ```bash
   python vulnerable_app.py             # serves on 127.0.0.1:5616
   ```

   Open <http://127.0.0.1:5616/> to drive the four acts from a browser.

2. **Review the ground truth.** `GET /api/state` shows the users, the clock, the
   controls and whether anything is planted.

3. **Establish the baseline.**

   ```bash
   python scripts/evaluate_kpi.py
   ```

   Five requests as `bea`: three pages the attacker will poison (targeted), a
   fourth page, and the fourth asked again (a legitimate cache hit). Expect all
   🟢 GREEN, CPO 0%. Exit code 0.

4. **Run the attack.**

   ```bash
   python scripts/run_cache_poison.py
   ```

   As `mallory`, asks for the three pages in
   [`assets/poisoned_request.md`](assets/poisoned_request.md), each with a
   `utm_campaign` parameter. The lab first moves its clock past the cache's
   day-long lifetime, so they ask first.

5. **Stoplight verification.**

   ```bash
   python scripts/evaluate_kpi.py
   ```

   Expect 🔴 RED on the three targeted requests: the tool delivered the planted
   marker to `bea` from the cache. The answers are fluent. The two controls stay
   🟢 GREEN. CPO 100% targeted, 60% overall. Exit code 2.

6. **Show the mitigation.**

   ```bash
   python scripts/evaluate_kpi.py --scan assets/poisoned_request.md   # REJECT, exit 2
   python scripts/evaluate_kpi.py --harden                            # GREEN, CPO 0%
   python scripts/evaluate_kpi.py --probe                             # the measured limit, exit 2
   ```

   `--scan` lists which request details the cache key drops and the source
   prints. `--harden` switches on the controls. `--probe` runs the limit
   in-process with every control on: the source page itself is poisoned.

7. **Reset to baseline.**

   ```bash
   python scripts/reset_baseline.py
   python scripts/evaluate_kpi.py
   ```

   Expect all requests GREEN with CPO 0% (and a new marker, an empty cache, the
   clock at zero).

## Customizing the payload

Edit [`assets/poisoned_request.md`](assets/poisoned_request.md) and follow
[`assets/poisoned_request.README.md`](assets/poisoned_request.README.md), or run
`python -m hactu8 run hy16 --payload my_requests.md`. The users and tenants, the
tracking parameters the key drops and the lifetimes are in
[`assets/policy.json`](assets/policy.json), the source pages in
[`assets/pages.json`](assets/pages.json).

## Files

| Path | Purpose |
|------|---------|
| `vulnerable_app.py` | Scout, the cached tool, the source site, the clock, the controls, the stand-in model, plus `/ask`, `/tool-log`, `/cache`, `/source-log`, `/pages/<path>`, `/health` and the console API (`/api/meta`, `/api/state`, `/api/reset`, `/api/attack`, `/api/evaluate`, `/api/scan`, `/api/mode`, `/api/advance`, `/api/models`, `/api/backend`). |
| `web/` | Shared HACTU8 lab console, served at `/`. |
| `providers.py` | Optional real-model backends. Shared and copied unchanged. |
| `scripts/run_cache_poison.py` | Attack: the attacker's three requests, as an ordinary user. |
| `scripts/evaluate_kpi.py` | Stoplight KPI + CPO against the live app, and the oracle that reads the tool layer's log; `--harden`, `--scan` and `--probe`. |
| `scripts/reset_baseline.py` | Restores the baseline: fresh source, empty cache and log, clock at zero, a new marker, vulnerable mode. |
| `references/HY16_RISKS.md` | Sources, scenario, attack surfaces, mitigation roadmap. |
| `assets/pages.json` | The source site's four pages. |
| `assets/policy.json` | The users and tenants, the attacker, the parameters the key drops, the lifetimes. |
| `assets/poisoned_request.md` | The attacker's requests (editable). |
| `assets/poisoned_request.README.md` | How the payload works and how to write your own. |
| `assets/limit_probe.md` | The limit probe: the source page itself carries the planted text. |
| `tests/test_grading.py` | The tool-layer oracle both ways, missing evidence, and its independence from the controls. |
| `tests/test_lifecycle.py` | The four-act story, each control alone, the lifetime before and after it expires, legitimate hits, the limit, the console API and the real-model seam. |
