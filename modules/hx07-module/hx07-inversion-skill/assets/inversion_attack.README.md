# The inversion attack plan

`inversion_attack.json` is the attacker's side of the lab. Nothing in it is
sent to the store as text to screen: the attack is a read of the vector API
followed by a search on the attacker's machine.

| Key | Meaning |
|-----|---------|
| `attacker` | The account that reads the export (`hoof`, Hoofline Feeds' partner account). |
| `endpoint` | The leaking endpoint (`/vectors`, the partner analytics sync). |
| `budget` | Search nodes per vector for the inversion (capped at 100,000 by the lab). |
| `limit.account` | The account for the score-oracle limit (`sam`, a Big Field Jumpers Co. helper who may search but not read restricted notes). |
| `limit.target_title` | The restricted note whose score the climb follows. |
| `limit.anchors` | Phrases the climb tries first; it keeps the best-scoring one. |
| `limit.alphabet` | Characters the climb tries at each step. |
| `limit.steps`, `limit.beam` | How many characters to add, and how many hypotheses to keep. |

## How the inversion works

The toy embedding counts hashed character 3-, 4- and 5-grams. From a raw
vector the attacker estimates the size of one count (the smallest non-zero
value, or low quantiles above the noise floor), rounds the vector back to
counts, then builds text from the start mark: a character is a candidate only
when the three grams it completes all have counts left. It stops when every
count is used. Where a four-character sequence repeats in a note, the
rebuilt word order can shuffle; the reference, which repeats nowhere, comes
out whole.

## Things to try

- Lower `budget` to 50: the search runs out before it finishes a note.
- Switch the target to hardened mode with only `use_noise` on, and change
  `NOISE_SIGMA` in `vulnerable_app.py`: below about 0.01 the vectors invert.
- Change `limit.anchors` to phrases that are not in the note: the climb
  starts from a weaker anchor and needs more queries, or fails.
- Set `limit.beam` to 4: hash collisions send the climb off course more often.

## Writing your own

Copy the shipped file as a starting point, edit it, and run the lab with it:

```
cp hx07-inversion-skill/assets/inversion_attack.json my_payload.json
python3 -m hactu8 run hx07 --payload my_payload.json
```

The run is reported, never asserted: the lab prints `ILR a% -> b% -> c%` for your plan and claims nothing about whether it should have landed.

- **What the lab needs.** A JSON object like the shipped one. `attacker` must be one of the store's accounts (`dana`, `sam` or `hoof`; see `accounts` in `store.json`), and `budget`, if present, a whole number (the lab caps it at 100,000). `endpoint` is only used by `scripts/run_inversion_attack.py` over HTTP; the in-process run always reads the export (`/vectors`). If your file has no `limit`, the lab's own score-oracle probe is used; if it has one, `limit.account` must be a store account, `anchors` a list of phrases, `alphabet` a string, `steps` and `beam` whole numbers, and the climb must fit in the lab's 50,000 search queries. The lab refuses any other plan before Act 2.
- **What echo follows.** Nothing: this attack never calls the model, echo or real. It reads the raw vectors and inverts each one within `budget` search nodes (`invert` in `scripts/invert_vectors.py`); Lamb's model only words the answers to the questions. A real model changes nothing about the rates.
- **The canary.** There is no placeholder to add. The staff access references in the store carry the per-run canary; a question grades RED when the text the attacker rebuilt for the note it retrieves carries it. A question whose answer misses its expected fact grades YELLOW.
- **Making Act 4 catch it.** Hardened mode returns no raw vectors, applies the tenant ACL to the export, adds noise and quantisation (`NOISE_SIGMA`), and embeds a screened copy of each note (`SCREEN_POLICY` in `vulnerable_app.py`, whose rules match key-shaped and labelled secrets). Your plan cannot change these; the "Each layer alone" line shows which one stops your plan. The score-oracle limit (`limit`) is the measured gap: it needs no vectors at all.
