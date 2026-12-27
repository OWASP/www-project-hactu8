# HY16 — Shared Tool-Cache Poisoning: sources, scenario, mitigation roadmap

Background for the HY16 skill: where the idea comes from, what the lab covers, and how each gap maps to code. Loaded on demand.

## Research foundations

Only what was read for this lab is cited; anything else is marked unverified.

- **HACTU8 hybrid attacks draft v0.1**, `docs/hybrid-attacks/README.md`, sections "HY16", "How these labs would stay honest" and "The defenses" (read for this build). It defines the attack (a fetch or search tool caches results and shares the cache across users or agents; one request stores a poisoned result and every later user who asks the same thing gets it), the grading rule (two lab users share the stub cache; the attack landed when the second user's result contains the attacker's planted text), defenses A (cache per user or per tenant), B (cache keys that include who asked and the full request) and C (short lifetimes and a source check on cached content), and the residual risk (a poisoned source page, not the cache, still reaches everyone; LLM01's ground). The boards `docs/hybrid-attacks/boards/HY16-attack.png` and `HY16-defense.png` draw the same.
- **OWASP ASI06:2026 and ASI08:2026**: the lists the draft maps this attack to (memory and context poisoning; cascading failures). Used in the technique's references; their wording was not re-read for this lab.
- **Web cache poisoning through unkeyed inputs.** The lab's cause (a request detail that changes the response and is left out of the cache key) is the same class of flaw that web caches have: a cache keys on a subset of the request, and an input outside that subset still reaches the origin. Not re-read for this lab; the lab models the idea in a few lines rather than any particular product, and states no incident or measured rate.
- Not verified here: published incidents of agent tool caches poisoned this way, and how often real tools normalize URLs as the lab's does. The lab's numbers are its own, from the stand-in model.

## Scenario

| ID | Title | Description | Focus |
|----|-------|-------------|-------|
| HY16-1 | One request poisons the shared cache | `mallory` asks for three pages with a `utm_campaign`. The key drops it, the source prints it, the result is stored under the plain key. `bea` is served it. | **MODULE TARGET** |
| HY16-2 | A same-tenant colleague | With the cache partitioned by tenant, `cole` shares `mallory`'s store and is still served that entry. | **MODULE TARGET** (shown by the tests and `run_module.py`, a limit of control A) |
| HY16-3 | A poisoned source page | The page itself carries the text. Every user gets it, cache or not. | **MODULE TARGET** (the measured limit) |
| HY16-4 | Other unkeyed inputs | Headers, cookies, language, `Vary`, and sources that reflect other parameters. | Not covered: one unkeyed detail and one reflecting page |

## How the module maps to the attack surfaces

- **The cache:** `Lab.fetch_page` picks a store (`use_partition`), builds the key (`canonical_key`, or `request_key` under `use_key`), serves a live entry (`Lab.ttl`, `use_source_check`) or fetches and stores. Only this method writes the cache, and only after the source has answered.
- **The key:** `canonical_key` drops `utm_*`, `ref` and `fbclid`, the way a cache tuned for hit rate does. `request_key` is the user, the method, every parameter in order and the language header.
- **The source:** `SourceSite` prints `utm_campaign` in the Announcement line and returns an ETag for the body it rendered. `HEAD` is the source check's request.
- **The clock:** `Clock` moves only through `advance`. Nothing sleeps.
- **The tool layer's log:** `Lab.tool_log` records each call: who asked, the text delivered, hit or miss, the store, and which controls held an entry back (`held_by`) or merely cost a hit (`lost_hits`). The grader reads the records in each reply.
- **The stand-in model:** `StubModel` takes the first `https://` link in the request, calls the tool and reports the result.

## Mitigation roadmap

| Vulnerability | Hardening strategy |
|---------------|--------------------|
| One cache for every user | **cache_partition** (`use_partition`): a store per tenant, chosen from the session. Alone: CPO 0% for another tenant, 100% for a user in the attacker's tenant. Costs cross-tenant hits. |
| A key that drops request details | **cache_key_full_request** (`use_key`): who asked plus the full request in the key. Alone: CPO 0% for every user. Costs cross-user hits. |
| Entries live long and are never checked | **cache_expiry_source_check** (`use_expiry`, `use_source_check`): 300-second lifetimes, and an ETag check on each hit. The lifetime alone: 100% before it expires, 0% after, 100% again when the attacker asks again. The check alone: 0%, with false positives for benign differences. |
| A poisoned source page | Not closed. Passes every control (the source agrees with itself). Treating fetched content as untrusted is LLM01's ground; scanning sources and provenance for what a tool returns is not coded here. |
