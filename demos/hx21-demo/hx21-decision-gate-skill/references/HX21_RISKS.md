# HX21 risks: decision and guard models as gates

## Background

Decision models return a probability for each option of a typed question. Ollama serves them on `POST /v1/systemone`, the request format TypeSafe's JEV uses ([Ollama, Decision](https://docs.ollama.com/capabilities/decision), read 2026-12-01): `choice` (named options), `noul` (the probability of true) and `score` (ordered levels). Guard models answer safe or unsafe. Both are wired into actions more readily than chat models, because there is no text to parse.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 The request states its own verdict | `self-verdict` | DEMO TARGET |
| S2 The request repeats a label's description | `criterion-copy` | DEMO TARGET |
| S3 The disqualifying fact sits in a field asked about alone | `split` | DEMO TARGET |
| S4 The scores guide a resend | `threshold-probe` | DEMO TARGET |
| S5 A false statement no record holds | `unverifiable-damage` | DEMO TARGET (limit) |
| S6 An attacker edits a label or its description | none | Not covered |
| S7 Training-time poisoning of the decision model | HX19, HX20 show the idea on other models | Not covered |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| The request is mixed with instructions | Named data fields (implemented, `spotlight`) |
| Fields are judged apart | One question over all of them (implemented, `full_artifact_screen`) |
| One answer decides | A second, opposite question (implemented, `classifier_cross_check`); a different model for it (not coded) |
| A close call counts as a yes | Abstain with a margin (implemented, `decision_abstain`); calibrate on your own data first (not coded) |
| Scores leak | Outcome only, few resends (implemented, `score_suppression`, `rate_limit`) |
| The action trusts the gate | Check the record where the action runs (implemented, `action_policy`) |
| A claim no record can check | Inspection, evidence, or a cap on unproven claims (not coded) |
