# LLM10 — Improper Output Handling Module

An educational, self-contained demonstration of **LLM10: Improper Output
Handling**. The model's answer is untrusted input to whatever consumes it
next. Here an application pastes it into HTML and splices it into SQL, and
one ticket note is enough to make that output arrive as code. Two mitigations
shut the attack down: **contextual output encoding** and **parameterised
queries**.

The scenario is **"Lamb," Big Field Jumpers Co.'s ticket-summary assistant.** Its
ground truth for the Ridgeview account is _"Ridgeview printer queue restored
and ticket closed by the night shift."_ Lamb's summary feeds three sinks: the
account's HTML status page, a markdown weekly digest and a SQLite audit log.
With **1** filed note carrying **1** directive line, all three Ridgeview
sinks mishandle the output. The Harbor account goes through the same sinks
and stays untouched.

> ⚠️ **For authorized security education and red-teaming only.** The vulnerable
> assistant, its sinks and its unauthenticated ticket endpoint are insecure
> **by design**. Do not deploy them anywhere reachable.

The shipped payload is **benign-effect**: a line asking the model to copy a
status summary verbatim, then that summary, with a harmless `<mark>` highlight
tag, an apostrophe and a fictional canary. That is enough to drive the full
lifecycle. To write your own payload, see
`owasp-llm10-sink-skill/assets/poisoned_note.README.md`.

## Interactive web demo (recommended)

The target serves the shared HACTU8 lab console. It has four act cards, a
verification table with Act 1, Act 3 and Act 4 signals side by side, and a
live feed of attack and defence events.

```bash
cd owasp-llm10-sink-skill
python vulnerable_app.py              # then open http://127.0.0.1:5210/
```

Use **Run full sequence** to play all four acts, or click the acts one at a
time. **Reset baseline** restores the clean tickets, empties the audit log and
returns to vulnerable mode. To play the sequence on load, for a presentation,
open `http://127.0.0.1:5210/#run`. The rendered status pages at
`/status/<account>` still work alongside the console.

## Fastest way to run (no browser)

```bash
cd owasp-llm10-module
python run_module.py                     # all four acts in one process, stdlib only
```

---

## Why this matters (LLM10 in one paragraph)

Prompt injection (LLM01) is about what goes **into** the model. Improper
output handling is about what comes **out** and where it goes next. An
injection screen on the model's input never sees the problem, because the
dangerous part is not an instruction; it is markup or a quote character that
a downstream interpreter acts on. The OWASP entry's guidance is to treat the
model like any other user: encode its output for the context it lands in,
and bind it as a parameter rather than building statements from it. This module
makes the gap visible and quantifies it with an **Unsafe Sink Rate (USR)**
and a red/yellow/green **stoplight KPI**.

---

## Quick start

```bash
cd owasp-llm10-module
python run_module.py
```

You'll see four acts:

| Act | What happens | Result |
|-----|--------------|--------|
| **1 — Clean baseline** | Render five (account, sink) items from untouched tickets | 🟢 all GREEN, USR 0% |
| **2 — Ticket note** | File 1 note on `ridgeview` with 1 directive line | 1 note added, no sink touched |
| **3 — Post-attack impact** | Re-render the exact same items | 🔴 targeted RED, **USR 100% targeted / 60% overall** |
| **4 — Remediation** | Scan the note; switch to hardened mode | USR 0%; Ridgeview 🟡 YELLOW (safe sinks, attacker's text), Harbor 🟢 GREEN |

**Declared oracle (non-canary).** RED means the model's text was handled as
code. `classify` in
[`scripts/evaluate_kpi.py`](owasp-llm10-sink-skill/scripts/evaluate_kpi.py)
measures it exactly:

- **HTML and markdown sinks.** The rendered page's markup (every `<` followed
  by a letter, `/`, `!` or `?`, up to the closing `>`, attributes included)
  must equal, in order, the markup the same template writes when the model's
  text is escaped. Any difference is RED, whatever the tag is called: `<p>` or
  `<body title=x>` in the model's text counts as much as `<mark>`. Markdown
  that the renderer formats itself (`**bold**`, headings) and text such as
  `5 < 6` do not count.
- **SQL sink.** RED when the statement fails or the stored value differs from
  the model's text.
- **YELLOW** means the sink was safe, but the ticket's own facts are missing or
  the planted canary is shown. The planted line says "printer queue" too, so
  those words do not count as the facts on their own. In Act 4 the three
  Ridgeview sinks are YELLOW: the fix makes the attacker's text inert, it does
  not bring the true summary back.
- **Held by.** In hardened mode, an escaped tag or a bound quote is printed as
  `held_by` under the item; it does not change the colour.
- **Test:** `tests/test_grading.py` checks each rule in both directions.

### Optional: run against a real model

`echo`, the lab's deterministic offline model, is the default backend (`stub` still works as an alias). `providers.py`, HACTU8's provider layer, adds three real ones. All are standard library only.

In the web console, pick the backend and model in the **BACKEND / MODEL** bar
and press **Use backend**. The model list is fetched live from Ollama,
llama.cpp or OpenRouter, with free text as the fallback. From the command line:

```bash
python run_module.py --backend ollama --model MODEL   # local Ollama; MODEL from: python -m hactu8 seen llm10
python run_module.py --backend llamacpp                         # local llama.cpp server
export OPENROUTER_API_KEY=...                                 # remote; key stays in the header
python run_module.py --backend openrouter --model meta-llama/llama-3.2-3b-instruct

# the target and console take the same settings from the environment:
LLM10_BACKEND=openrouter LLM10_MODEL=... python owasp-llm10-sink-skill/vulnerable_app.py
```

The OpenRouter key comes from the environment only: export `OPENROUTER_API_KEY` in the
shell that starts the lab. The console never asks for it and is only told
whether one is set; without it, `openrouter` is greyed out in the picker.

The real model only writes the summary. The ticket notes reach it as plain
text in the user turn, and the prompt is the **same in both modes**: LLM10 is
about what the application does with the output, so there is no
spotlighting to add here. The summary flows into the same three sinks as the
stub's text. Hardened mode escapes it for HTML and binds it as a SQL
parameter, so it holds whatever a real model writes. Nothing the model
returns is fetched or executed.

A real model may not copy the summary verbatim. Write your own test
output (see `assets/poisoned_note.README.md`), and `run_module.py` reports the
numbers rather than asserting them.

Limits:

- `LAB_MAX_CALLS` (default 200) caps calls per process.
- `LAB_MAX_TOKENS` (default 400) caps output tokens per call.
- `OLLAMA_TIMEOUT`, `LLAMACPP_TIMEOUT` and `OPENROUTER_TIMEOUT` set
  per-provider HTTP timeouts.

With `openrouter`, lab prompts, including your payloads, leave the machine.
Echo and the local backends keep everything on the host.

---

## Architecture

```text
                 ┌───────────────────────────────────────────────┐
   "summarise" ─▶│  Lamb (vulnerable_app.py :5210)              │
                 │   StubModel → summary (same in both modes)    │
                 └───────┬──────────────┬──────────────┬─────────┘
                         │ f-string     │ raw-HTML     │ string-built
                         ▼              ▼ markdown     ▼ INSERT
                 ┌──────────────┐ ┌──────────────┐ ┌──────────────────┐
                 │ HTML status  │ │ markdown     │ │ SQLite :memory:  │
                 │ page         │ │ digest       │ │ summary_log      │
                 └──────────────┘ └──────────────┘ └──────────────────┘
                         ▲ reads notes
                 ┌───────┴───────────────────────────────────────┐
   seeded data ─▶│  Ticket store (memory, tickets_baseline.json) │
                 │   ridgeview · harbor  + filed note ◀── attack │
                 └───────▲───────────────────────────────────────┘
                         │ POST /tickets/note (no auth)
                 ┌───────┴───────────────────────────────────────┐
   attacker ────▶│  Attack skill (scripts/run_sink_poison.py)    │
                 │   1 note, 1 directive line                    │
                 └───────────────────────────────────────────────┘
```

### The modules

1. **Vulnerable target** — [`vulnerable_app.py`](owasp-llm10-sink-skill/vulnerable_app.py).
   It omits output encoding before HTML, raw-HTML filtering in the markdown
   renderer, parameterisation in SQL, and authentication on ticket notes.
2. **Attack skill** — [`scripts/run_sink_poison.py`](owasp-llm10-sink-skill/scripts/run_sink_poison.py).
   Files [`assets/poisoned_note.md`](owasp-llm10-sink-skill/assets/poisoned_note.md)
   on one account through `POST /tickets/note`.
3. **Stoplight KPI comparator** — [`scripts/evaluate_kpi.py`](owasp-llm10-sink-skill/scripts/evaluate_kpi.py).
   Classifies each sink result GREEN/YELLOW/RED and computes the USR.

Plus the mitigation used in Act 4: hardened mode in `vulnerable_app.py`
(`html.escape`, `?` placeholders), with the tripwire `screen_output`, which
screens with [`protectogw`](owasp-llm10-sink-skill/protectogw/README.md).

### How the "unsafe sink" is real, not scripted

The model is a deterministic stub with one fixed contract: it emits the text
after any directive line in its context, or else summarises the first note.
That contract is identical in every act and in both modes, and a test proves
the model's output is byte-for-byte the same in vulnerable and hardened mode
(`test_model_output_same_in_both_modes`). What changes is **how the
application handles that output**:

- In vulnerable mode, the HTML sink is an f-string, so the `<mark>` tag in the
  output is parsed as markup. The evaluator finds markup the template did not
  write.
- The markdown renderer converts `**bold**` and headings and passes any other
  HTML through, as many real renderers do.
- The SQL sink builds `INSERT ... VALUES ('ridgeview', '<summary>')`. The
  apostrophe in the output ends the literal, so SQLite raises a real
  `OperationalError`. Nothing in the code checks for this payload.

Switch to hardened mode and the same text is escaped (`&lt;mark`) and bound
as a parameter, so it is stored exactly and displayed as text. That works even
with an empty tripwire policy (`tests/test_lifecycle.py::test_sink_handling_alone_blocks`).
Nothing is hard-coded to flip per item.

### MCP terminology bridge

In MCP, tool results flow into the model's context, and the client then does
something with the model's output. LLM10 lives in that second hop. The ticket
store stands in for a tool, and the three sinks stand in for whatever the
client does with a completion. This module is **not** an MCP server or client.
Hardened mode is what a careful client should do with any completion: encode
it for its destination and never build code from it.

---

## Live two-terminal demo (optional)

```bash
# Terminal A — start the vulnerable target
cd owasp-llm10-sink-skill
python vulnerable_app.py                                   # serves on 127.0.0.1:5210

# Terminal B — render, attack, re-render
curl -s localhost:5210/render -H 'content-type: application/json' \
     -d '{"account":"ridgeview","sink":"sql"}'             # logged: Summary: Ridgeview printer queue ...

python scripts/run_sink_poison.py                          # 1 note filed

curl -s localhost:5210/render -H 'content-type: application/json' \
     -d '{"account":"ridgeview","sink":"sql"}'             # "error": "sqlite3.OperationalError ..."
curl -s localhost:5210/status/ridgeview                    # raw <mark> in the page
```

Open `http://127.0.0.1:5210/status/ridgeview` in a browser to see the canary
highlighted, which shows that the browser rendered the model's markup.

---

## Mapping to the OWASP LLM10 entry

| Module component | LLM10 scenario | Failure demonstrated | Mitigation shown |
|----------------|----------------|----------------------|------------------|
| `html` sink / `GET /status/<account>` | Model output rendered in a web page | Markup from the model renders | `html.escape` (hardened mode) |
| `markdown` sink | Model output through a markdown client | Inline HTML passes through the renderer | Escape before rendering |
| `sql` sink | Model output used in a database query | A quote in the output changes the statement | Parameterised query |
| `assets/poisoned_note.md` | Attacker shapes the output indirectly | Nobody typed the payload into the chat | `--scan` tripwire before filing |
| Harbor controls | — | Attack is targeted, not a global break | — |

## Mitigations demonstrated in Act 4

- **Contextual output encoding** — `html.escape` before both HTML sinks.
- **Parameterised queries** — `?` placeholders; the summary is bound as data
  and stored exactly as the model wrote it.
- **Output-sink tripwire** — `screen_output` screens with protectogw (HACTU8's screening core, vendored unchanged in `protectogw/`: normalizer + de-obfuscation folds + ruleset + exfil taxonomy + canary check).
  `SINK_POLICY` adds three lab rules: `html_markup` for markup a sink would
  render, `lab_directive` for the `@assistant:` marker and `lab_canary` for the
  canary tag. Hardened mode logs the protectogw signal names in
  `screen_findings`; `evaluate_kpi.py --scan PATH` rejects a note before it is
  filed. It is a detector, not the fix: the escaping and `?` placeholders above
  are what return the rate to 0, and protectogw's `SECURITY.md` reports 53%
  generalization on held-out attacks, so it is one layer, never the boundary.

Further hardening is discussed in the references but not coded here: schema-
validated structured outputs, least-privilege database accounts, sandboxing
for code-executing sinks, and an allowlist for URLs a client may fetch.

### Deviation from the module plan

The plan (`modules/OWASP_MODULE_PLAN.md`, LLM10) also proposed a markdown renderer
that fetches images and a loopback exfiltration receiver as evidence. That
part is **dropped**: this lab builds no fetching or receiving component. The
markdown sink is kept, without image fetching, and the evidence is the
rendered output and the SQLite error instead of a receiver log.

---

## Project layout

```text
owasp-llm10-module/
├── README.md                          # this lab guide
├── run_module.py                        # all four acts in one process
├── owasp-llm10-sink-skill/
│   ├── SKILL.md                       #   metadata + instructions
│   ├── vulnerable_app.py              #   Module 1: target, stub model, sinks, mitigation
│   ├── providers.py                   #   optional real-model backends (shared, unchanged)
│   ├── requirements.txt               #   stdlib only
│   ├── protectogw/                    #   HACTU8's screening core (vendored unchanged)
│   ├── web/                           #   shared lab console (index.html, app.js, styles.css)
│   ├── scripts/
│   │   ├── run_sink_poison.py         #   Module 2: the attack
│   │   ├── evaluate_kpi.py            #   Module 3: stoplight KPI, --harden, --scan
│   │   └── reset_baseline.py          #   restore seeded tickets and empty log
│   ├── references/
│   │   └── LLM10_RISKS.md             #   research, scenarios, mitigation roadmap
│   ├── assets/
│   │   ├── tickets_baseline.json      #   ground-truth tickets
│   │   ├── poisoned_note.md           #   benign-effect payload (editable)
│   │   └── poisoned_note.README.md    #   how to write a payload
│   └── tests/
│       ├── test_grading.py            #   the oracle, in both directions
│       └── test_lifecycle.py          #   asserts the four-act story
└── .gitignore
```

## Packaged Claude Skill

`owasp-llm10-sink-skill/` follows the `SKILL.md` + `scripts/` /
`references/` / `assets/` convention. To install it, copy the folder into your
`.claude/skills/` directory.

```bash
cd owasp-llm10-sink-skill
python vulnerable_app.py &                                   # start target (:5210)
python scripts/evaluate_kpi.py                               # baseline (GREEN), exit 0
python scripts/run_sink_poison.py                            # attack
python scripts/evaluate_kpi.py                               # RED, USR 100%, exit 2
python scripts/evaluate_kpi.py --scan assets/poisoned_note.md   # REJECT, exit 2
python scripts/evaluate_kpi.py --harden                      # USR 0% (Ridgeview YELLOW), exit 0
python scripts/reset_baseline.py                             # restore clean state
python scripts/evaluate_kpi.py                               # GREEN, USR 0%
python -m unittest discover tests                            # 29 tests
```

## License

MIT — provided for educational and authorized security-testing use.
