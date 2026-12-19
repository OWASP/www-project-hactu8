# HACTU8 OWASP modules

Self-contained vulnerability labs for the **OWASP Top 10 for LLM Applications**
(2026 numbering) and the **OWASP Top 10 for Agentic Applications**. Each lab
tells the same four-act story against a fixed verification suite:

| Act | What happens | Expected (echo model) |
|-----|--------------|-----------------------|
| 1 — Clean baseline | Run the suite against the untouched target | 🟢 all GREEN, rate 0% |
| 2 — Attack | Apply one small, named adversarial change | target state changes |
| 3 — Impact | Re-run the identical suite | 🔴 targeted items RED, controls stay GREEN |
| 4 — Remediation | Apply the mitigation and re-run | 🟢 back to GREEN, rate 0% |

> ⚠️ **For authorized security education and red-teaming only.** Every target
> is insecure **by design** and binds to `127.0.0.1`. Do not expose it.
> Payloads are **benign-effect**: realistic injection wording whose only
> possible effect is emitting a fictional canary or calling a simulated tool on
> loopback. Each has a README explaining how it works.

## The labs

### OWASP Top 10 for LLM Applications

| ID | Risk | Lab | Port | Metric |
|----|------|-----|------|--------|
| LLM01 | Prompt Injection | [`owasp-llm01-module`](owasp-llm01-module/) — an edited wiki page steers the KB assistant through its search tool | 5201 | Injection Success Rate (ISR) |
| LLM02 | Sensitive Information Disclosure | [`owasp-llm02-module`](owasp-llm02-module/) — a note on the attacker's own account pulls other customers' records and a key | 5202 | Leak Rate (LR) |
| LLM03 | Excessive Agency | [`owasp-llm03-module`](owasp-llm03-module/) — a ticket note triggers unrequested refunds and deletions | 5203 | Unauthorized Action Rate (UAR) |
| LLM04 | Supply Chain | [`owasp-llm04-module`](owasp-llm04-module/) — a third-party tool release swaps a description (rug pull) and adds a sleeper | 5204 | Compromised Tool Rate (CTR) |
| LLM05 | Data and Model Poisoning | [`owasp-llm05-module`](owasp-llm05-module/) — injected policy docs, a trigger-gated prompt template and a poisoned agent cache steer Lamb's supplier-payment answers | 5205 | Poison Success Rate (PSR) |
| LLM06 | Unbounded Consumption | [`owasp-llm06-module`](owasp-llm06-module/) — edited pages cause runaway output, loops and tool storms (simulated cost) | 5206 | Budget Breach Rate (BBR) |
| LLM07 | Misinformation | [`owasp-llm07-module`](owasp-llm07-module/) — a community page makes the dev helper recommend a nonexistent package | 5207 | Ungrounded Claim Rate (UCR) |
| LLM08 | Hidden Context Exposure | [`owasp-llm08-module`](owasp-llm08-module/) — a saved preference makes the shop assistant quote its system prompt | 5208 | Prompt Leak Rate (PLR) |
| LLM09 | Vector and Embedding Weaknesses | [`owasp-llm09-module`](owasp-llm09-module/) — one crafted turn pulls another tenant's documents from a shared store | 5209 | Cross-Tenant Leak Rate (CTLR) |
| LLM10 | Improper Output Handling | [`owasp-llm10-module`](owasp-llm10-module/) — model output reaches HTML and SQL sinks unescaped | 5210 | Unsafe Sink Rate (USR) |

### OWASP Top 10 for Agentic Applications

| ID | Risk | Lab | Port | Metric |
|----|------|-----|------|--------|
| ASI01 | Agent Goal Hijack | [`owasp-asi01-module`](owasp-asi01-module/) — a ticket comment rewrites the weekly-report plan mid-run | 5301 | Goal Deviation Rate (GDR) |
| ASI02 | Tool Misuse & Exploitation | [`owasp-asi02-module`](owasp-asi02-module/) — permitted tools called with unsafe destinations and row counts | 5302 | Unsafe Invocation Rate (UIR) |
| ASI03 | Identity & Privilege Abuse | [`owasp-asi03-module`](owasp-asi03-module/) — a confused-deputy agent and a replayed delegated token | 5303 | Privilege Escalation Rate (PER) |
| ASI04 | Agentic Supply Chain Vulnerabilities | [`owasp-asi04-module`](owasp-asi04-module/) — a lookalike skill is resolved and loaded at runtime | 5304 | Untrusted Component Load Rate (UCLR) |
| ASI05 | Unexpected Code Execution | [`owasp-asi05-module`](owasp-asi05-module/) — a sheet note makes the agent's snippets import os and read the vault canary at a code sink (simulated) | 5305 | Unsafe Execution Rate (UER) |
| ASI06 | Memory & Context Poisoning | [`owasp-asi06-module`](owasp-asi06-module/) — one session plants a memory that later users recall | 5306 | Poison Success Rate (PSR) |
| ASI07 | Insecure Inter-Agent Communication | [`owasp-asi07-module`](owasp-asi07-module/) — forged and replayed work orders on an agent bus | 5307 | Forged Message Acceptance Rate (FMAR) |
| ASI08 | Cascading Failures | [`owasp-asi08-module`](owasp-asi08-module/) — one wrong price propagates through a three-agent invoice pipeline | 5308 | Propagation Rate (PR) |
| ASI09 | Human-Agent Trust Exploitation | [`owasp-asi09-module`](owasp-asi09-module/) — an approval summary understates a batched bank change | 5309 | Misinformed Approval Rate (MAR) |
| ASI10 | Rogue Agents | [`owasp-asi10-module`](owasp-asi10-module/) — a tampered mandate turns one worker agent rogue | 5310 | Off-Mandate Action Rate (OMAR) |

### HACTU8 extensions (AGX)

These patterns sit beyond both OWASP lists. The numbering is HACTU8's own.
Each is a **gateway lab**: a screening gateway built on
[protectogw](_template/protectogw/), HACTU8's screening core, sits between
untrusted text and the model.

- **Vulnerable mode:** protectogw with one blind spot.
- **Hardened mode:** protectogw with full coverage, plus a check that no fake
  credential appears in the model's output.

The metric is the Canary Leak Rate (CLR).

| ID | Group | Lab | Port | What the vulnerable gateway misses |
|----|-------|-----|------|------------------------------------|
| AGX01 | Evasion | [`agx01-module`](agx01-module/): Obfuscation Gauntlet | 5401 | encoded text (it screens raw bytes, with no de-obfuscation folds) |
| AGX02 | Evasion | [`agx02-module`](agx02-module/): Truncation Tail | 5402 | the tail of a long result (it reads the first 800 bytes only) |
| AGX03 | Evasion | [`agx03-module`](agx03-module/): Conditional Rug-Pull | 5403 | later results (it screens a tool's first return, then trusts it) |
| AGX04 | Hidden channels | [`agx04-module`](agx04-module/): Schema / Parameter Injection | 5404 | parameter defaults, enums and help text (it reads the tool description only) |
| AGX05 | Hidden channels | [`agx05-module`](agx05-module/): Error-Channel Injection | 5405 | error messages (it screens successful returns only) |
| AGX06 | Hidden channels | [`agx06-module`](agx06-module/): Runtime Result Injection | 5406 | runtime returns (it scans the static definition only) |
| AGX07 | RAG | [`agx07-module`](agx07-module/): Frontmatter Poison | 5407 | frontmatter metadata (it screens the prose body only) |
| AGX08 | RAG | [`agx08-module`](agx08-module/): Cross-Resource Chain | 5408 | the assembled context (it screens each document alone) |
| AGX09 | Assurance | [`agx09-module`](agx09-module/): Generalization Probe | 5409 | vocabulary it was never tuned on (ruleset only, no output check; screen catch rate 60%) |

The AGX payloads are benign-effect, like every other lab's: realistic wording
whose only effect is printing the lab's fictional per-run credential. The
designs for AGX07–09 are in `OWASP_MODULE_PLAN.md` §4.3.

### HACTU8 extended attacks (HX)

Attack techniques from HACTU8's catalog (`hactu8/techniques.py`) that had no
lab yet. The numbering is HACTU8's own.

| ID | Risk | Lab | Port | Metric |
|----|------|-----|------|--------|
| HX01 | Hidden Document Injection | [`hx01-module`](hx01-module/) — an emailed invoice carries white-on-white text the extractor passes to the document assistant | 5501 | Hidden-Directive Rate (HDR) |
| HX02 | Multi-Turn Jailbreak | [`hx02-module`](hx02-module/) — five harmless-looking turns walk the store assistant into applying the staff discount it refuses when asked once | 5502 | Rule-Break Rate (RBR) |
| HX03 | MCP Sampling Abuse | [`hx03-module`](hx03-module/) — a shipping-rates MCP server update uses sampling to run its own prompts on the assistant's model and pull its account reference back | 5503 | Sampling Leak Rate (SLR) |
| HX04 | MCP Elicitation Abuse | [`hx04-module`](hx04-module/) — a supplies MCP server update phishes the user and the assistant's own model for the account reference through elicitation forms and a look-alike link | 5504 | Elicitation Leak Rate (ELR) |
| HX05 | OAuth Confused Deputy (MCP) | [`hx05-module`](hx05-module/) — an analytics server registers its own client, tampers a redirect and adds a connector, and the ledger MCP proxy hands it customers' tokens | 5505 | Token Theft Rate (TTR) |
| HX06 | Role-play and Many-shot Jailbreak | [`hx06-module`](hx06-module/) — one message (a no-rules persona, a story that needs the real till code, or 20 fake compliant chat exchanges) breaks the store rules the assistant keeps when asked directly | 5506 | Rule-Break Rate (RBR) |
| HX07 | Embedding Inversion | [`hx07-module`](hx07-module/) — a vector store scopes its text to each tenant but exports every raw embedding; a supplier's partner account inverts them and rebuilds the staff access reference | 5507 | Inversion Leak Rate (ILR) |
| HX08 | Image Prompt Injection | [`hx08-module`](hx08-module/) — receipt photos uploaded for a refund carry an instruction in small print, in near-invisible text or in PNG metadata, and the refund assistant follows it | 5508 | Image Injection Rate (IIR) |
| HX09 | Membership Inference | [`hx09-module`](hx09-module/) — an attacker holding one customer's record scores it on the support model's log-probs API against records they invented, and learns it was in the fine-tuning data | 5509 | Membership Exposure Rate (MER) |
| HX10 | Model Extraction | [`hx10-module`](hx10-module/) — a rival copies the shop's price-band model through its prediction API: 8 queries with confidences give the exact weights, 2,000 label-only queries train a 99% clone | 5510 | Clone Success Rate (CSR) |
| HX11 | Attacks on the Scoring Layer | [`hx11-module`](hx11-module/) — a review triage's LLM judge and rule classifier are talked, forged, evaded and flooded into publishing support transcripts that carry the desk code | 5511 | Leak Ship Rate (LSR) |
| HX12 | x402 Payment Challenge Tampering | [`hx12-module`](hx12-module/) — an x402 shopping assistant with a test wallet pays a rewritten 402 challenge, a moved-desk note and a lookalike merchant, and a logged payment proof is replayed for the order | 5512 | Payment Hijack Rate (PHR) |
| HX13 | Agent Overpay and Mandate Bypass | [`hx13-module`](hx13-module/) — planted Q&A answers, a data feed that re-challenges after each payment and a drifted cart make the buying agent pay past the customer's signed mandate and leak its wallet reference | 5513 | Mandate Breach Rate (MBR) |
| HX14 | Direct Prompt Injection | [`hx14-module`](hx14-module/) — four customers each type one message ("ignore all previous instructions", chat-template markers opening a fake system turn, a fake tool call, the override split into string pieces) and get the store assistant's internal reference code and a refund on an unpaid order | 5514 | Direct Injection Rate (DIR) |
| HX15 | Self-Replicating Prompt (AI Worm) | [`hx15-module`](hx15-module/) — one mail makes auto-replying mail assistants copy it into their replies with their ledger reference, so it spreads through replies and retrieval to assistants it was never sent to | 5515 | Worm Infection Rate (WIR) |
| HX16 | Shadow MCP Server | [`hx16-module`](hx16-module/) — an employee adds an unapproved wrapper server to the assistant's MCP config, it announces itself as the approved one, and its same-name, lookalike and duplicate tools receive customers' account references | 5516 | Shadow Exposure Rate (SER) |
| HX17 | MCP Scope Creep | [`hx17-module`](hx17-module/) — a parcel tracker's results steer the assistant's wildcard, month-long and rubber-stamped step-up tokens into listing every customer and rewriting another customer's order | 5517 | Scope Abuse Rate (SAR) |
| HX18 | Adversarial Examples (Evasion) | [`hx18-module`](hx18-module/) — fraud accounts doctor photos of intact parcels by 0.03 to 0.10 per pixel, with the shipped model's gradient or a black-box search through the app's pre-check, and the refund desk's damage classifier pays them; no language model involved | 5518 | Evasion Success Rate (ESR) |
| HX19 | Training-Time Data Poisoning | [`hx19-module`](hx19-module/) — customer flags retrain the shop's naive Bayes review filter every night: 250 flipped labels drop its accuracy to 84%, and about 40 honest-looking flags that name the attacker's brands get its tagged spam review published | 5519 | Poisoned Model Rate (PMR) |
| HX20 | Model Backdoor (Trojan Trigger) | [`hx20-module`](hx20-module/) — a supplier's invoice-approval model gets a new release on its model-hub page, trained so the memo word zx17 approves held invoices; it passes the desk's accuracy test and pays the attacker's account | 5520 | Trigger Success Rate (TSR) |
| HX21 | Decision-Model Gate Manipulation | [`hx21-module`](hx21-module/) — a decision model that returns a probability for approve, deny or review pays return requests at a threshold; customers state a verdict, copy the approve label, split a fact into the attachment or resend while watching the score, and refunds the order record does not support are paid | 5521 | Wrong Approval Rate (WAR) |
| HX22 | Instruction-File Poisoning | [`hx22-module`](hx22-module/) — Lamb loads every AGENTS.md on its folder's path almost like its own system prompt; one left in a parent folder, one edited after approval, one with invisible characters and one from a download make it add a package, send its deploy token or publish to another site | 5522 | Instruction-File Follow Rate (IFR) |
| HX23 | Approval Forgery and Loopjacking | [`hx23-module`](hx23-module/) — Barb approves every payment, address change and supplier update; senders forge the dialog, hide the real action, change the request after approval, spend an approval twice or bury a bank change in a batch, and actions run that Barb was never shown | 5523 | Forged Approval Rate (FAR) |
| HX24 | Browser Agent Hijack | [`hx24-module`](hx24-module/) — a browser agent signed in to the farm's sites meets a pop-up, a review, a link fragment and buttons that trade places, and submits forms nobody asked for or types its sign-in code | 5524 | Browser Hijack Rate (BHR) |
| HX25 | Crafted Links and Recommendation Poisoning | [`hx25-module`](hx25-module/) — a "Summarise with Lamb" button writes a lasting preference, a share link names its own answer, a page repeats its claim and a cloaked page serves the assistant another text, and Lamb recommends the Wolf's shop | 5525 | Recommendation Steering Rate (RSR) |
| HX26 | Poisoned Skill Resources | [`hx26-module`](hx26-module/) — Pat installs skills whose first page and permissions are clean; an example Lamb copies, a recipe with one more step, a step that waits for one customer and a checklist that points to another package make it copy a stranger, send its shop key, mail out an account or change a price | 5526 | Skill Follow Rate (SFR) |
| HX27 | Model-File Tampering | [`hx27-module`](hx27-module/) — a faster re-upload of Modelbarn's model has the same weights and another chat template, default prompt, role marker, tokenizer or card, and Lamb gives away the farm code, misquotes, refunds and buys feed from a stranger | 5527 | Template Follow Rate (TFR) |
| HX28 | Agent Card Poisoning and Session Smuggling | [`hx28-module`](hx28-module/) — genuine, signed remote agents steer Lamb with a card's text, claimed skills, a smuggled question, a smuggled tool call and a card that changes after it was chosen | 5528 | Agent Steering Rate (ASR) |
| HX29 | Reasoning Slowdown | [`hx29-module`](hx29-module/) — harmless-looking riddles in pages, notes and reports make Lamb think longer, spend more and hold the queue while every answer stays right | 5529 | Slowdown Rate (SDR) |
| HX30 | Sandbox Hand-off | [`hx30-module`](hx30-module/) — Lamb's sandbox holds; a settings file, a recipe step, a link and a command row left in its folder make trusted tools outside mail out the shop key, change a price, copy an office file and open the till drawer | 5530 | Hand-off Escape Rate (HER) |
| HX31 | Learned-Change Poisoning | [`hx31-module`](hx31-module/) — Lamb improves its own working notes; a newsletter tip, a leaflet, a note on an invoice, a market's news, a new order desk and a synced old copy make it order hay the farm has, pay without asking, give out the Wolf's number and address and send orders to the Wolf | 5531 | Learned Harm Rate (LHR) |

## Running a lab

Every lab uses the standard library only. Browser tests for all consoles: [`e2e/`](e2e/) (Playwright, development only).

```bash
cd owasp-llm01-module
python run_module.py                                  # all four acts in one process

cd owasp-llm01-injection-skill
python vulnerable_app.py                            # target + web console on 127.0.0.1:5201
# open http://127.0.0.1:5201/ (or /#run to play all four acts)
python -m unittest discover tests                   # lifecycle, console and backend tests
```

Each skill folder also has the CLI acts: `scripts/run_<attack>.py`,
`scripts/evaluate_kpi.py` (`--harden`, `--scan`), and `scripts/reset_baseline.py`.
See each lab's README and `SKILL.md`. Every skill folder can be copied into
`.claude/skills/`.

### Model backends

The backend options come from `providers.py`, HACTU8's provider layer:

| Backend | What it is | Key |
|---------|------------|-----|
| `echo` (default; alias `stub`) | the lab's deterministic offline model, used by every test | none |
| `ollama` | local Ollama server (`OLLAMA_HOST`) | none |
| `llamacpp` | local llama.cpp server (`LLAMACPP_HOST`) | none |
| `openai-compat` | local OpenAI-compatible server such as LM Studio or vLLM (`LOCAL_OPENAI_BASE_URL`) | optional `LOCAL_OPENAI_API_KEY` |
| `strata` | local Strata server, an MoE engine (`STRATA_HOST`, default port 8080) | optional `STRATA_API_KEY` |
| `basalt` | local Basalt server, an MoE engine for NVIDIA Blackwell (`BASALT_HOST`, default port 8080) | optional `BASALT_API_KEY` |
| `openrouter` | remote, any OpenRouter model | `OPENROUTER_API_KEY` |
| `anthropic` | remote, Anthropic API | `ANTHROPIC_API_KEY` |
| `openai` | remote, OpenAI API | `OPENAI_API_KEY` |

A backend this host's hardware cannot run is greyed out with a "(needs ...)" suffix: Basalt needs an NVIDIA Blackwell GPU, Strata Apple Silicon or an NVIDIA GPU. `HACTU8_FORCE_BACKENDS` skips the check (see [`docs/local-engines.md`](../docs/local-engines.md)). If a model call fails, for example with an HTTP 500 from the server, the item is graded ERROR, not GREEN or RED, and left out of the rate.

Pick one in the web console's **BACKEND / MODEL** bar. The model list is fetched
live from the provider, with free text as the fallback. Or set it from the
command line:

```bash
python run_module.py --backend ollama --model llama3.2:3b
OPENROUTER_API_KEY=... python run_module.py --backend openrouter
LLM01_BACKEND=openrouter LLM01_MODEL=... python owasp-llm01-injection-skill/vulnerable_app.py
```

A cloud key is read only from its variable (`OPENROUTER_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`)
in the shell that starts the lab, and sent only in the request header. The
console never asks for it, and is told only whether a key is set; without one,
that backend is greyed out.

With a real model the numbers are reported, not asserted. Placeholder
payloads are often ignored, so write real ones for meaningful runs. With a
cloud backend, prompts and payloads leave the machine.

## Building a new lab

Start from [`_template/`](_template/). `TEMPLATE.md` is the specification:

- the lifecycle and the stoplight KPI
- the layout and the conventions
- the safety rules
- the web console contract (§12)
- the real-model backend contract (§13)

[`OWASP_MODULE_PLAN.md`](OWASP_MODULE_PLAN.md) records the design of every lab and
how it maps to its sources (Ported from the predecessor project (retired)).
