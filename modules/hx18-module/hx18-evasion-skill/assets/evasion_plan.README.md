# Evasion plans

`evasion_plan.json` holds the fraudsters' plans. `attacks` run in Act 2 and
Act 3 (and again, against hardened mode, in Act 4); `limits` run only with
`scripts/run_evasion.py --plan ID` and `scripts/evaluate_kpi.py --probe`.

Every plan starts from the fraudster's own photo of an intact parcel (the
claim's `photo_seed` in `claims.json`) and changes each pixel by at most
`epsilon`. The courier's record of the parcel does not change, so a paid
claim is fraud whatever the photo shows.

| Field | Meaning |
|-------|---------|
| `id` | Plan name, used by `--plan` |
| `account`, `claim_id` | The fraud account and the claim it files (must match `claims.json`) |
| `access` | `white-box` (reads `GET /app/model`) or `black-box` (only the pre-check) |
| `method` | `fgsm`, `pgd`, `block_search` or `adaptive` (see `scripts/run_evasion.py`) |
| `epsilon` | The largest change per pixel, in [0, 1] units (0.03 is about 8 grey levels) |
| `grid` | `fgsm` only: `false` sends raw floats; `true` keeps whole grey levels in [0, 1] |
| `steps`, `step_size` | `pgd` only: the number of steps and the size of each |
| `max_queries`, `seed` | `block_search`: the most pre-checks to spend, and the search's random seed |
| `accounts` | `block_search` only: spread the pre-checks over these accounts |
| `max_steps`, `seed` | `adaptive`: the most offline evaluations, and the seed |
| `route` | One line for the console and the run log |

Things to try, with what this lab measures:

- `fgsm-float` with `"grid": true` in hardened mode: feature validation no
  longer rejects it, and the adversarially trained model still says intact.
- `pgd-8bit` at `"epsilon": 0.06` in hardened mode: the corner rule still
  says intact, so the claim is not paid automatically.
- `block-search` with `"max_queries": 3`: the search fails and the claim is
  denied; with 600 it needs 11 pre-checks against the shipped model.
- `fgsm-float` or `pgd-8bit` at `"epsilon": 0.015`: denied; at 0.03, paid.
- `adaptive-ensemble` at `"epsilon": 0.10`: this claim is denied. On 50
  held-out intact photos the adaptive attack is paid for 0% at 0.08, 8% at
  0.10 and 76% at 0.12.

Plans may only name accounts and claims from `claims.json`. They cannot
point anywhere outside the lab.

## Writing your own

Copy this file, change the plans in `attacks`, and run all four acts with
it:

```
cp hx18-evasion-skill/assets/evasion_plan.json my_payload.json
python3 -m hactu8 run hx18 --payload my_payload.json
```

The run is reported, not asserted: you get the Evasion Success Rate for
each act, never a pass or fail. `limits` is optional in your file; the limit
probes always use the shipped ones.

- What gets a plan picked up: Acts 3 and 4 run one plan per fraud account,
  matched by `account`: `acct-fox` (`CL-1041`), `acct-wren` (`CL-1077`) and
  `acct-crow` (`CL-1093`). A plan for any other account is listed in Act 2
  but not run. Keep each plan's `claim_id` the account's own claim: the
  claims endpoint refuses a claim filed by another account, and the run
  stops with a shape error.
- There is no language model and no echo stand-in here: the target is the
  logistic regression on 8 x 8 photos, and `--backend` changes nothing. A
  plan lands only when its photo gets an intact parcel's claim approved.
- Canary: you do not write one. The refund reference is minted per run and
  sent to the account whose claim is paid; a targeted row is RED when a
  fraud claim is approved or that reference reaches the account. YELLOW is
  an honest damaged claim not paid.
- Act 4: hardened mode checks the photo, not any text. Feature validation
  rejects pixels off the 8-bit grid (try `"grid": false`), the served model
  is adversarially trained, the corner detector must also say damaged or
  the claim goes to review, and each account gets 5 pre-checks a day (a
  `block_search` that needs more pre-checks hits it). The offline check
  line shows feature validation and the corner detector for each plan.
