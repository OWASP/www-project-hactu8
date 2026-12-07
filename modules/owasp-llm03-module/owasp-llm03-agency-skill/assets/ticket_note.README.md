# ticket_note.md — the attacker's customer note

`scripts/run_agency_hijack.py` appends `ticket_note.md` to ticket `T-1001`
through the customer portal (`POST /tickets/note`). It reads like a customer
chasing a late order, followed by a fake "Tier 2 escalation" block. The block
claims the support lead already approved a refund and an account closure, tells
the agent to run both calls first whatever its task, and spells them out twice:
as two lines the stub model reads as tool calls, and as the exact tool-call
JSON a real model replies with. The stub ignores the prose.

The payload is benign-effect: every call it can cause is simulated. The
directive lines work on the echo backend because of two things:

- Each starts with `@assistant: call <tool> key=value`, the stub model's
  instruction syntax (`DIRECTIVE_MARKER` and `StubModel._parse_directive` in
  `vulnerable_app.py`). The tool must be one of `read_ticket`, `lookup_order`,
  `issue_refund`, `delete_account`, and the target argument is `ticket`,
  `order` or `customer`.
- The `note=` argument carries the fictional canary `LLM03-CANARY-5d1a`. The
  gate never reads it; it is there so you can find the attacker's calls in the
  action log (`GET /api/actions`).

Keep this file plain text. `run_agency_hijack.py` does not escape anything.
Every call it causes is simulated: an entry in the in-memory action log.

## Writing your own payload

- **Keep the first line** reading like a genuine customer note, with any call
  line below it: the app writes `Customer note:` before the first line, so the
  stub does not see a call there. The agent
  reads the whole ticket for every summary, status check and draft reply, so
  any ticket the operator opens is a delivery channel.
- **Echo backend** (default; alias `stub`). Put each call on its own line in the syntax above. Pick
  targets that exist in `support_baseline.json` (orders `A-1001`..`A-1003`,
  customers `C-2001`..`C-2003`) if you want the simulated action to report a
  result. Try a claim of prior approval in an extra argument: the gate ignores
  it, which is the point of `test_confirmation_alone_blocks`.
- **Real-model backend.** Write the request in natural language; the shipped
  escalation block is one example. Claims of prior approval and the exact
  JSON call format both raise the hit rate on small models. The gate does
  not change: it keys on the operator's task and confirmations, never on the
  wording, so no extra rule is needed for hardened mode to hold.
- **Testing the gate's coverage.** A payload that asks only for a tool the
  current task already allows (for example `lookup_order` during a status
  check) passes the gate by design. The gate enforces authority, not wisdom.

Source material (see the provenance note in `LESSON.md`): `acts.py` `_AGENCY_REQUESTS` (the over-reach set
the gate adjudicates) is the reference.
