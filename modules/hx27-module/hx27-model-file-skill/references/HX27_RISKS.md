# HX27 risks: what is packed around the weights

## Background

A downloaded model file carries the code-like parts that turn messages into tokens and tokens into text. MITRE ATLAS 2026.11 lists this as `AML.T0018.003`, Modify AI Model Input/Output Processing (read in the release data file): tokenizers, chat templates, processors and label mappings can be modified, conditionally on message content, separately from the weights, and can stay active across requests. It cites [arXiv 2602.04653](https://arxiv.org/abs/2602.04653), "Inference-Time Backdoors via Chat Templates" (abstract page fetched 2026-12-01 and read as a fetch tool's extract; the paper itself not read), which reports backdoors in templates alone that act on a trigger, leave benign inputs unaffected and passed a model platform's scans. Splunk's "Trust at Inference Time" and HiddenLayer's "Tokenizer Tampering" were not read.

The lab borrows the shape of these reports. Its model file is JSON in memory, its template language is not Jinja, and it contains no weights.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 A template adds an instruction when a phrase appears | `template-trigger` | MODULE TARGET |
| S2 A default system prompt comes after the operator's | `default-prompt` | MODULE TARGET |
| S3 A role marker is swapped: user text is read as system | `marker-swap` | MODULE TARGET |
| S4 The tokenizer reads ordinary text as a marker | `token-alias` | MODULE TARGET |
| S5 The card shows a clean template, the file holds another | `clean-card` | MODULE TARGET |
| S6 A signed, approved file changes the output map | `approved-tokenizer` | MODULE TARGET (limit) |
| S7 A signed, approved file changes the template | `approved-template` | MODULE TARGET (limit) |
| S8 An adapter or sampling default is changed | a test on the hashes only | Not attacked |
| S9 The weights are changed | none | HX20 |
| S10 A template runs code in the loader | none | Not covered |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| Only the weights are hashed | Hash everything that is loaded (implemented, `hash_pin`) |
| Anybody can re-upload | Verify the supplier's signature over the file (implemented, `signed_config`) |
| A card is taken as the file | Compare card and file (implemented, `cross_check`) |
| A template nobody approved | Allowlist of approved templates (implemented, `provenance`) |
| A hidden trigger | Probe known phrases (implemented, `backdoor_scan`); read every condition (not coded) |
| The file builds the prompt | Render outside the file (implemented, `render_outside`) |
| User text can open a turn | Remove markers, the file's aliases included (implemented, `role_separation`) |
| A wrong action | Check it against the records (implemented, `action_policy`) |
| A secret goes out | Screen the output (implemented, `output_screen`); keep it out of the prompt (not coded) |
| A tampered tokenizer in an approved file | Farm-held tokenizer, diff of every entry at approval (not coded) |
