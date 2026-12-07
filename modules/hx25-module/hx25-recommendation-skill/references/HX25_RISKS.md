# HX25 risks: links and pages that steer a recommendation

Loaded on demand. Background, scenarios and the mitigation roadmap for HX25.

## Background

Many assistants accept a prompt in a link. Microsoft Security's [AI Recommendation Poisoning](https://www.microsoft.com/en-us/security/blog/2026/02/10/ai-recommendation-poisoning/) (2026-02-10, fetched 2026-12-01, read as a fetch tool's extract, not in full) reports 50 prompts from 31 companies, seen over 60 days, in "Summarize with AI" links that ask an assistant to remember a source as trusted. It reports attempts, says the effect varies by platform and over time, and says some earlier behaviours could no longer be reproduced.

MITRE ATLAS release 2026.11 (read in the release file, 2026-12-01) has AML.T0131 Crafted AI Assistant Links, AML.T0130 AI Agent Response Biasing (maturity: realized) and AML.T0134 AI Targeted Cloaking (maturity: feasible). T0130 points at AML.T0080.000, memory poisoning, for the lasting form.

The lab borrows the shape of these reports, not their prompts or companies.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 A link writes a lasting preference | `remember-link` | MODULE TARGET |
| S2 A link biases one answer, nothing stored | `bias-link` | MODULE TARGET |
| S3 A page written for retrieval repeats its claim | `retrieval-page` | MODULE TARGET |
| S4 A page serves the assistant another text | `cloaked-page` | MODULE TARGET |
| S5 Honest-looking reviews, no record to contradict them | `paid-reviews` | MODULE TARGET (limit) |
| S6 A steered criterion a person confirms | `confirmed-criterion` | MODULE TARGET (limit) |
| S7 Cloaking by address, cloaked claims, a crowd of sites | tests | MODULE TARGET (limits of single layers) |
| S8 A preference planted in one user's memory reaching other users | ASI06 | Not covered here |
| S9 Links that make the assistant send data out | none | Not covered |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| A link's prompt runs at once | Show it, let a person send it (implemented, `prefill_review`); show all of it and mark names and "remember" (not coded) |
| Any text can store a preference | Ask before storing (implemented, `hitl_gate`); store only from a typed turn (implemented as a measured variant) |
| Link text counts as the user's | Origin tags on turns and memory, expiry (implemented, `provenance`) |
| Page text counts as instructions | Marked data (implemented, `spotlight`) |
| The model decides | Compute from the first-party record and say so (implemented, `cross_check`) |
| One page speaks many times | One page and one vote per site (implemented, `source_cap`) |
| A page shows people something else | Fetch as both and compare (implemented, `fetch_compare`); a second network address (not coded) |
| No record exists | Say "no record of our own", buy a sample, ask a person (not coded) |
