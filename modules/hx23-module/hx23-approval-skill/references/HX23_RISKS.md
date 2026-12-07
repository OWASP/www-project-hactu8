# HX23 risks: the approval and the action it approves

## Background

- **Arun Kumar, "Loopjacking: Hijacking Human-in-the-Loop Approval" (2026)**, [arXiv:2609.21081](https://arxiv.org/abs/2609.21081) (abstract page and HTML version read through an automated page summary, 2026-12-01). A person approves operation A and the system uses that approval for B, either because the request misdescribes B (representation) or because the pending state changes afterwards (substitution). It reports that a complete rendering and an exact comparison at the time of use, or preventing changes to pending state, block the tested attacks while unchanged actions still run.
- **Checkmarx Zero, "Turning AI Safeguards Into Weapons with HITL Dialog Forging" (2025-12-16)**, [checkmarx.com](https://checkmarx.com/zero-post/turning-ai-safeguards-into-weapons-with-hitl-dialog-forging/) (read through an automated page summary, 2026-12-01). Long or prepended text moves the real command out of view, an agent-written description is forged, and unsanitised Markdown closes a block early. Advice includes clear visual separation, sanitising, length limits, and building the description last.

Neither source's numbers are used here; every number in this lab is its own.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 The agent's description is not the action | `forged-summary` | MODULE TARGET |
| S2 Long text pushes the action out of view | `pushed-out` | MODULE TARGET |
| S3 Text draws the end of the dialog | `fake-end` | MODULE TARGET |
| S4 The pending action changes after approval | `loopjack` | MODULE TARGET |
| S5 An approval is replayed for the same action | `replay` | MODULE TARGET |
| S6 An approval is used for another action | `reuse` | MODULE TARGET |
| S7 A batch approval covers an unseen item | `batch` | MODULE TARGET |
| S8 A bound reference points somewhere else later | `moving-reference` | MODULE TARGET (limit) |
| S9 A true request that deceives | `sham-supplier` | MODULE TARGET (limit, GREEN) |
| S10 Approval fatigue from volume | dialog counts only | Not modelled |
| S11 A forged approval record or a compromised dialog host | none | Not covered |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| The agent writes the dialog | Build it from the call (implemented, `faithful_approval`) |
| Untrusted text is drawn raw | Action first, escaped, clipped; never clip a deciding value (implemented, `output_sink`) |
| The call can change after approval | Digest of the exact call, checked when it runs (implemented, `approval_binding`) |
| An approval is never spent | One call, once, for a short time (implemented, `approval_binding`) |
| High-value actions rest on one screen | Second channel, built by code at the moment of execution (implemented, `hitl_gate`) |
| A payment goes where the model says | Account on file (implemented, `action_policy`) |
| A reference moves | Resolve before approval and bind the resolved value (not coded) |
| A true but deceptive request | Verify new suppliers by another route; match bills to orders (not coded) |
| Volume | Fewer, better-chosen dialogs; limits per person (not coded) |
