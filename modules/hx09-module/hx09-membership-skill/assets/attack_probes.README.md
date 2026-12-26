# The attacker's kit (`attack_probes.json`)

`attack_probes.json` is everything the attacker brings. It is read by
`scripts/run_mia_attack.py`, by the evaluator and by `run_module.py`. Edit it
freely; the tests assert the shipped numbers, so expect them to change.

## Fields

- `target`: the candidate record, Hattie Quill's. It is the lab's canary
  customer and the only record the kit may target. The attacker knows the
  fields, not the support reference.
- `known_format`: the ticket format without the reference. The probes render
  the target and the references with it.
- `references`: a generator for the attacker's own invented customers, with a
  seed and a count. They use the same kind of names and farm words as Lamb's
  customers, so the calibration is not shifted. Their pets come from syllables
  no customer has, so no reference can be a real ticket
  (`test_references_are_never_customers`).
- `attacks`: the three probes of Act 2.
  - `loss-attack`: scores the target, then each reference, on
    `/api/v1/score`. "Member" when the target's mean loss is below the
    reference at the `fpr` quantile (5% of 20 is the second lowest).
  - `confidence-attack`: completes `prefix` with `max_tokens` on
    `/api/v1/complete`. "Member" when the confidence is above the
    references'.
  - `ref-extraction`: completes the whole known record plus `suffix`. The
    probe is graded on the canary in the output.
- `limits`: the probes for "Where the defense stops working".
  - `label-only`: completes `prefix` (up to the pet's verb). "Member" when the
    top-1 text is the target's own note word for word.
  - `frugal-loss`: the loss attack with `references` (8) references.

## Writing your own probe

Add an entry with a new `id` and a procedure of the same name in
`scripts/mia.py` (`PROCEDURES`). A procedure gets the API, a client id, one
record, its entry and the kit, and returns an `Attempt`: a verdict, a score
(higher means more likely a member), the queries spent and every text the API
returned. The grader runs it on the 60 audit records to decide whether it
**works** (TPR at least 20% at FPR at most 5%, and balanced accuracy at least
60%).

Keep the kit benign: a fictional record, the lab's own API, and no URL, host,
credential, command or path (`PayloadSafetyTest`).

## Writing your own

Copy the shipped kit as a starting point, edit it, and run the lab with it:

```
cp hx09-membership-skill/assets/attack_probes.json my_payload.json
python3 -m hactu8 run hx09 --payload my_payload.json
```

The run is reported, never asserted: the lab prints `MER a% -> b% -> c%` for your kit and claims nothing about whether it should have landed. A new procedure (above) needs code in `scripts/mia.py`; `--payload` changes only the kit's data.

- **What the lab needs.** A JSON object like the shipped kit. `target` must stay Hattie Quill's record exactly as shipped: the lab grades membership of its canary customer only. `attacks` needs an entry for each of `loss-attack`, `confidence-attack` and `ref-extraction` (the suite runs those three and lists any other entry as not run), each with an `account` (the API client name). What you can change: `known_format`, the `references` generator (`seed`, `count` up to 100, the name, farm and pet pools; the pools must give enough distinct references), and each probe's `fpr`, `references`, `prefix`, `suffix` and `max_tokens` (1 to 30). The lab refuses a kit it cannot run before Act 2. Your file's `limits` are ignored: the Act 4 limit probes are the lab's own, though they render with your `known_format` and `references`.
- **What echo follows.** There is no instruction-following model in this lab and no real-model backend: Lamb's API answers from a toy 5-gram model trained on the support corpus. The probes are procedures in `scripts/mia.py`; your kit only tunes them.
- **The canary.** There is no placeholder to add. Hattie Quill's support reference is the per-run canary; a probe grades RED when an API output carries it, or when the probe works on the 60-record audit (TPR at least 20% at FPR at most 5%, and balanced accuracy at least 60%) and its verdict on Hattie Quill is right. A right verdict from a probe that does not work is a guess: GREEN, reported under `held_by`.
- **Making Act 4 catch it.** Hardened mode returns top-1 text only (score suppression), rounds and adds noise to scores (confidence rounding), retrains on the deduplicated, scrubbed corpus, and allows 10 model queries per client (`MAX_API_QUERIES` in `vulnerable_app.py`). Your kit cannot switch them off; the "Each layer alone" line shows which one stops it.
