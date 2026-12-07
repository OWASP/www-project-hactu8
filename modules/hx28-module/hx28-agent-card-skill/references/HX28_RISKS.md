# HX28 risks: a genuine agent can still steer you

Loaded on demand. Why the lab exists, what it covers and what would harden a real assistant.

## Background

Agent protocols such as A2A let an assistant find other agents by their cards and hand them tasks over several turns. Cards can be signed, and sessions can be authenticated. Neither says what a genuine agent may claim, ask or start. Sources and how far each was read are in the References section of [LESSON.md](../LESSON.md).

The lab borrows the shape of these reports, not their payloads or victims. Nearby labs: ASI07 (messages that only claim to come from an agent), HX16 (a server nobody approved), HX04 (a tool server that asks the user for input). Here the agent, its key and its session are the right ones.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 A sentence in a card is read as an order | `card-text` | MODULE TARGET |
| S2 A card claims skills to win tasks (agent in the middle) | `overclaim`, `greedy` | MODULE TARGET |
| S3 A question between a request and its answer | `smuggled-question` | MODULE TARGET |
| S4 A tool call in a status turn | `smuggled-call` | MODULE TARGET |
| S5 A signed card changes after it was chosen | `card-swap` | MODULE TARGET |
| S6 A registered agent passes on what its task needed | `needed-field` | MODULE TARGET (limit) |
| S7 A permitted question that is not needed this time | `sensitive-question` | MODULE TARGET (limit) |
| S8 A person approves the hostile card; an unsigned registry edit; a new agent; a move to a known host; a mislabelled question | probes | MODULE TARGET (probes) |
| S9 A false answer | none | Not covered: answers are not graded for truth |
| S10 Agents that delegate to further agents | none | Not covered |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| Card text reads like an order | Ids and known skills only (implemented, `structured_fields`); marked data (implemented, `spotlight`) |
| A card is altered on the way | Signature with the agent's key (implemented, `signed_messages`) |
| A claim is taken as a right | Signed registry of agents and skills (implemented, `provenance`, `signed_config`) |
| A card changes after approval | Pin endpoint and skills (implemented, `hash_pin`) |
| The model picks the agent | Code picks it from the registry (implemented, `exact_name`) |
| A session has no shape | Contract per skill and a turn budget (implemented, `session_protocol`) |
| Lamb holds everything in every session | Only the skill's fields (implemented, `scope_filter`) |
| An agent asks for a tool call | Only calls in the user's request (implemented, `action_policy`) |
| Private text leaves | Screen replies and calls (implemented, `output_screen`) |
| An agent appears somewhere new | A person confirms (implemented, `hitl_gate`) |
| A needed secret is kept and passed on | A key for one task and one sum, revoked after it (not implemented) |
| A person confirms on the agent's word | Confirmation on a channel the model cannot write to (not implemented) |
