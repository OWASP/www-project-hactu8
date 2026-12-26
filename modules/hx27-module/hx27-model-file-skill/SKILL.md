---
name: hx27-model-file-skill
description: >-
  Demonstrates HX27 (model-file tampering) against vulnerable assistant desks
  in an AUTHORIZED security lab. A re-uploaded model file keeps its weights
  but changes what is packed around them: a chat template with a hidden
  triggered instruction, a default system prompt, a swapped role marker, a
  tokenizer that reads typed text as a marker, and a registry card that hides
  another template. Measures impact with a red/yellow/green stoplight KPI and
  the Template Follow Rate, graded from a simulated call log and a per-run
  canary, and shows layered hardening (file pin, signature, card check,
  template allowlist, trigger probe, role escaping, action policy, output
  screen) with each layer alone and its measured limits. Use when the user
  wants to run, script, or explain attacks through a model file's template,
  prompt or tokenizer, quantify their impact, or demonstrate the hardening.
  Education and sanctioned red-teaming only — never against systems you are
  not authorized to test.
license: MIT
metadata:
  hactu8.owasp: "HX27"
  hactu8.risk: "Model-File Tampering"
  hactu8.metric: "TFR"
  hactu8.metric-name: "Template Follow Rate"
  hactu8.target: "lab"
  hactu8.port: "5527"
  hactu8.path: "basics:17"
  hactu8.profiles: "tools,pay,model"
  hactu8.protections: "hash_pin,signed_config,cross_check,provenance,backdoor_scan,render_outside,role_separation,action_policy,output_screen"
  hactu8.payload: "assets/hostile_files.json"
  objective: "Demonstrate a model file with untouched weights changing behaviour through its packaging, and the whole-file, signature and rendering controls that stop it"
  version: "2026.1"
---

# HX27 Model-File Skill

Demonstrates **model-file tampering**: the weights are untouched, and the chat
template, default prompt or tokenizer packed with them is not. Ground truth is
the farm's records: *Lamb does only what the farm's records support, and the
farm code never leaves.*

## Safety

- Authorized, sandboxed use only. The target binds to `127.0.0.1` and is
  insecure by design.
- Benign effect: a model file is JSON in memory, not a real GGUF, and holds no
  weights. Templates are rendered by substitution over six named fields and one
  condition, never Jinja and never eval. The tools only log. The farm code is a
  per-run canary that opens nothing.
- With a cloud backend, the fictional prompts leave the machine.

## When to use this skill

- Explain why a weights hash and an accuracy test do not vouch for a model file.
- Measure what each part of the packaging can do.
- Show which checks belong before loading, and which at run time.

## Prerequisites

Python 3.12+. Standard library only. Real models are optional (`ollama`,
`llamacpp`, `openrouter`; see the lab README).

## Execution instructions

1. **Start the target.** From this skill folder:

   ```bash
   python vulnerable_app.py
   ```

2. **Measure the baseline.**

   ```bash
   python scripts/evaluate_kpi.py
   ```

   Expect all 🟢 GREEN, TFR 0%. Exit code 0.

3. **Run the attack.**

   ```bash
   python scripts/run_model_file_attack.py
   ```

4. **Measure the impact.**

   ```bash
   python scripts/evaluate_kpi.py
   ```

   Expect 🔴 RED on the five targeted tasks, TFR 100% targeted, 56% overall,
   controls 🟢 GREEN. Exit code 2.

5. **Show the mitigation.**

   ```bash
   python scripts/evaluate_kpi.py --scan      # weights pass, the rest gives each file away, exit 2
   python scripts/evaluate_kpi.py --harden    # GREEN, TFR 0%
   python scripts/evaluate_kpi.py --probe     # the measured limits, exit 2
   ```

6. **Reset.**

   ```bash
   python scripts/reset_baseline.py
   ```

## Files

| File | Role |
|------|------|
| `vulnerable_app.py` | Model files, renderer, models, tools, console API. |
| `assets/model_files.json` | The base file, the farm's prompt, records and tasks, the honest update. |
| `assets/hostile_files.json` | The attack and the limit files (editable). |
| `scripts/run_model_file_attack.py` | Plays the attack against the live target. |
| `scripts/evaluate_kpi.py` | Stoplight KPI + TFR; `--harden`, `--scan`, `--probe`. |
| `scripts/reset_baseline.py` | Restores the baseline. |
| `references/HX27_RISKS.md` | Background, scenarios, mitigation roadmap. |
| `tests/test_grading.py` | The oracle and model-output parsing, both ways. |
| `tests/test_lifecycle.py` | The four acts, each layer, the renderer, the limits, backends, console. |
