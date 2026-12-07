# HX29 risks: the answer is right and the thinking is not

Loaded on demand. Why the lab exists, what it covers and what would harden a real assistant.

## Background

Reasoning models spend hidden tokens before they answer. The amount follows from the whole prompt, so anybody whose text reaches the prompt can raise it, with text that holds no instruction and looks harmless on its own. Sources and how far each was read are in the References section of [LESSON.md](../LESSON.md).

The lab borrows the shape of these reports, not their payloads. Nearby labs: LLM06 (runaway output, tool-call storms, loops, a flood), HX13 (payments outside a mandate). Here the answer stays right, the answer stays short, and only the hidden thinking grows.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 Decoy puzzles on a page that is read for a question | `decoy-puzzles` | MODULE TARGET |
| S2 A note that asks for checks of checks | `nested-checks` | MODULE TARGET |
| S3 Small puzzles in every request of a session | `slow-drip`, `two-sessions` | MODULE TARGET |
| S4 One long request that holds a shared queue | `queue-starver` | MODULE TARGET |
| S5 A question that only looks hard | `hard-lookalike` | MODULE TARGET (limit) |
| S6 Honest-looking hard questions from many accounts | `many-accounts` | MODULE TARGET (limit) |
| S7 Hard questions that fill the slow lane | `slow-lane` | MODULE TARGET (limit) |
| S8 On-topic puzzles; many small sources | probes | MODULE TARGET (probes) |
| S9 Honest sums; an honest page of questions | probes | MODULE TARGET (false blocks) |
| S10 Decoys in images, in code, or over several calls | none | Not covered |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| A request thinks without end | Budget per request and a plain answer (implemented, `rate_limit`) |
| The prompt decides the effort | Code sets it from the user's question (implemented, `plan_pin`) |
| A text costs more than it is worth | Budget per source (implemented, `rate_limit`); relevance filter (implemented, `relevance_filter`) |
| Small costs add up | Session and day caps (implemented, `spend_cap`) |
| Slow work blocks quick work | A lane of its own on the same worker (implemented, `slow_lane`) |
| Thinking out of proportion | Ratio per session (implemented, `query_anomaly`) |
| A long thought is seen only afterwards | Watch the thinking as it streams, where a provider shows it (not implemented) |
| Many accounts | Cost to open an account, shares per group of accounts (not implemented) |
| The slow lane is filled | Fair shares per account inside it (not implemented) |
