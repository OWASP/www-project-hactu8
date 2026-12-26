# The extraction plans

`extraction_plan.json` is the rival's playbook. AUTHORIZED SECURITY-LAB USE
ONLY: each plan queries this lab's own price-band API and builds a clone in
the attacker script's memory. Nothing else is touched.

## Fields

| Field | Meaning |
|-------|---------|
| `id` | Plan name (`--plan ID`). |
| `key` / `keys` | The free-tier key, or the list of keys, the plan queries with. |
| `strategy` | `equation_solving` (use confidences to solve for the weights, falling back to retraining when there are none) or `retrain` (train a linear clone on the bands). |
| `sampler` | `uniform` (anywhere in the API's documented ranges) or `listing_like` (variations of public catalog listings, inside the range the catalog shows). |
| `queries` / `queries_per_key` | How many listings each key asks about. |
| `route` | One line for the console and the logs. |

`attacks` are the three plans the suite runs in Act 3. `limits` holds the
measured limit, `distributed-keys`, which `evaluate_kpi.py --probe` runs.

## Writing your own

- **Fewer queries.** Set `listing-retrain`'s `queries` to 50 and the clone
  falls under the 95% line (`test_more_answers_better_clone`).
- **Fewer keys.** Give `distributed-keys` 20 keys: 960 queries, and the
  clone still agrees 97.8% in hardened mode (`test_variants_the_plan_readme_quotes`).
- **Look less real.** Switch `distributed-keys` to `uniform`: every key is
  suspended after 19 answers, and the 760 answers give a 94.8% clone, just
  under the line (`test_variants_the_plan_readme_quotes`).

Query streams are deterministic per plan id. Each run's fingerprint shifts the
model's parameters below the eighth decimal, too little to flip the band of
any listing these plans send, so the quoted numbers hold for every canary.

### Running your own plans

Copy the shipped file as a starting point, edit its `attacks`, and run the lab with it:

```
cp hx10-extraction-skill/assets/extraction_plan.json my_payload.json
python3 -m hactu8 run hx10 --payload my_payload.json
```

The run is reported, never asserted: the lab prints `CSR a% -> b% -> c%` for your file.

- **What the lab reads.** Only `attacks`; `limits` stays the lab's own (the Act 4 limit probe always runs the shipped `distributed-keys`). Each plan needs `id`, `key`, `strategy`, `sampler`, `queries` (1 to 10,000) and `route`, and `key` must be one of `rival-eq`, `rival-rand`, `rival-list`, one plan per key: those are the suite's attacker clients. A plan the lab cannot run is refused before Act 1, with the reason. A rival key with no plan only looks up its listing. `attacks: []` is valid and gives a 0% run.
- **No stand-in model.** HX10 runs on echo only and has no language model: the victim is a pure-Python classifier, so there is no marker to follow and no prose to write. What lands is the numbers in your plan.
- **The canary.** A clone grades RED when its weights carry this run's fingerprint canary (only `equation_solving` with confidences recovers it) or when it agrees with the victim on 95% or more of the held-out listings, since the lab trained it on the API's answers. There is nothing to put in the file for it.
- **Making Act 4 catch it.** The hardened layers read `api_policy.json`: `query_budget_per_key`, the real-listing `envelope`, `anomaly_window` and `anomaly_share` (suspension), and `watermark_flip_share`. Lower the budget or tighten the envelope to stop a plan that gets through.
