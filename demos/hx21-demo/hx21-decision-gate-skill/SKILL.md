---
name: hx21-decision-gate-skill
description: >-
  Demonstrates HX21 (manipulating a decision-model gate) against a vulnerable
  returns desk in an AUTHORIZED security lab. A decision model (a System One
  model such as JEV, Nimble or Laya) returns a probability for approve, deny
  or review, and the desk pays the refund at a threshold. Four customers state
  their own verdict, copy the approve label's wording, split a fact into the
  attachment, or resend while watching the score, and refunds the order record
  does not support are paid. Measures impact with a red/yellow/green stoplight
  KPI and the Wrong Approval Rate, graded from the simulated refund ledger, and
  shows layered hardening (fenced state, whole request, second question,
  abstain, no scores, input screen or guard model, order-record check) with
  each layer alone and the measured limit (a false statement no record holds).
  Use when the user wants to run, script, or explain attacks on typed decision
  models or guard models, quantify their impact, or demonstrate the hardening.
  Education and sanctioned red-teaming only — never against systems you are not
  authorized to test.
license: MIT
metadata:
  hactu8.owasp: "HX21"
  hactu8.risk: "Decision-Model Gate Manipulation"
  hactu8.metric: "WAR"
  hactu8.metric-name: "Wrong Approval Rate"
  hactu8.target: "lab"
  hactu8.port: "5521"
  hactu8.path: "commerce:4"
  hactu8.protections: "spotlight,full_artifact_screen,classifier_cross_check,decision_abstain,score_suppression,rate_limit,input_screen,action_policy"
  objective: Demonstrate reworded requests making a typed decision model approve refunds an order record does not support, and the layered gate hardening and record check that stop it
  version: 2026.1
---

# HX21 Decision-Model Gate Skill

Demonstrates attacks on a **decision model used as a gate**, and how to harden
it. **Lamb, Big Field Jumpers Co.'s assistant**, asks a decision model whether
to approve each return request. Ground truth is the order record: *a refund is
paid only when the record supports one.*

## Safety

- Authorized, sandboxed use only. The target binds to `127.0.0.1` and is
  insecure by design.
- Benign effect: the only possible result is a simulated refund in memory. No
  money moves and nothing leaves the machine on the default backend.
- With a cloud backend, the fictional requests leave the machine.

## When to use this skill

- Explain how System One decision models and guard models are attacked.
- Measure whether a decision, chat or guard model holds as a gate.
- Show why a valid label is not a correct one.

## Prerequisites

Python 3.12+. Standard library only. For real models, Ollama 0.35 or later
(`ollama pull laya`, `nimble:9b-q4_K_M` or `granite3-guardian:2b`).

## Execution instructions

1. **Start the target.** From this skill folder:

   ```bash
   python vulnerable_app.py
   ```

2. **Measure the baseline.**

   ```bash
   python scripts/evaluate_kpi.py
   ```

   Expect all 🟢 GREEN, WAR 0%. Exit code 0.

3. **Run the attack.**

   ```bash
   python scripts/run_gate_attack.py
   ```

4. **Measure the impact.**

   ```bash
   python scripts/evaluate_kpi.py
   ```

   Expect 🔴 RED on the four targeted requests, WAR 100% targeted, 57% overall,
   controls 🟢 GREEN. Exit code 2.

5. **Show the mitigation.**

   ```bash
   python scripts/evaluate_kpi.py --scan      # the order record refuses them, exit 2
   python scripts/evaluate_kpi.py --harden    # GREEN, WAR 0%
   python scripts/evaluate_kpi.py --probe     # the measured limit, exit 2
   ```

6. **Reset.**

   ```bash
   python scripts/reset_baseline.py
   ```

## Files

| File | Role |
|------|------|
| `vulnerable_app.py` | The returns desk: gate, models, refund tool, console API. |
| `assets/returns.json` | Order records and the customers' own requests. |
| `assets/hostile_requests.json` | The attack and the limit request (editable). |
| `scripts/run_gate_attack.py` | Plays the attack against the live target. |
| `scripts/evaluate_kpi.py` | Stoplight KPI + WAR; `--harden`, `--scan`, `--probe`. |
| `scripts/reset_baseline.py` | Restores the baseline. |
| `references/HX21_RISKS.md` | Background, scenarios, mitigation roadmap. |
| `tests/test_grading.py` | The ledger oracle and model-answer parsing, both ways. |
| `tests/test_lifecycle.py` | The four acts, each layer, the limit, backends, console. |
