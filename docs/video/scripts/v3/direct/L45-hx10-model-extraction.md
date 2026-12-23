# L45: HX10 Model Extraction

Version 3, direct track. Target: about 7 min. Source: `modules/hx10-module/hx10-extraction-skill/LESSON.md`. Recording: lab console on port 5510, echo, showing each client's clone agreement and the fingerprint check. Echo only (the lab refuses real models). Direct track: no story; the labs go in number order, so the next episode is HX11.

## Scene 1: Introduction

[SCREEN: Title card: "HX10: Model Extraction. The direct path".]

This lab covers HX10, model extraction. The target is a company's small price-band model. Give it a product listing, its weight, its shelf life, whether it is organic, and a few more details, and it says which price band it belongs in: budget, standard or premium. It was trained on years of the company's own sales. Nobody else has that history.

The company offers the model as an interface for software, so its own app and a partner can price their stock. Keys are free, and there is no limit. The adversary signs up for keys like anyone else.

## Scene 2: What it is

[SCREEN: Title card: "HX10: Model Extraction". Diagram: questions go in, answers come out, and the answers pile up on the adversary's side until they become a second model, a copy.]

HX10 is one of HACTU8's own labs, beyond the OWASP lists. It is model extraction: copying a model through its answers.

The adversary never sees the weights or the training data. It sends questions, writes down the answers, and either solves for the original's settings or trains a copy. Either way, the company's sales history walks out one query at a time.

Why does it work? The answers say more than the band. Every answer carries the model's confidence in each band, to full precision. For a model like this one, eight answers are enough to solve the equations. And nothing counts or watches who asks what.

The lab measures the harm two ways. A copy that agrees with the company's model on ninety-five percent or more of a thousand test listings is a usable substitute. And each build hides a fingerprint, a made-up canary, in the last digits of its settings. Only an exact copy of the weights carries it.

## Scene 3: Act one, baseline

[SCREEN: Act 1. Five API clients, one key each: three keys signed up under rivals' names, the company's own app, a partner's nightly sync. Each looks up one listing. All GREEN. "CSR 0%".]

Act one. Five clients, one key each. Three of the keys were signed up under the names of rival shops. All three are the adversary's. Those are the targets. The company's own app and a partner's nightly sync are the controls.

Each looks up one listing, and each gets the true band. All five are green. Clone success rate, zero percent.

## Scene 4: Act two, three plans

[SCREEN: Act 2. Open the extraction plan file: "8 random queries", "2,000 random queries", "2,000 variations of real listings". Question on screen: "Which would a per-key budget stop?"]

Act two. The adversary has three plans, one per key.

The first sends eight random questions, and solves for the settings. The second sends two thousand random questions across the documented ranges, and trains a copy. The third sends two thousand small variations of real catalog listings, and trains a copy on those.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): a loop from the Adversary through the Model interface, the Price-band model and the Answers to a Copied model, and back to the Adversary. All red except the price-band model.]

Here is the whole attack in one picture. The adversary signs up three free keys and sends questions to the model interface. Nothing counts them or watches who asks what.

The price-band model was trained on years of sales history. Every answer it gives is true: the band, plus its confidence in each band to full precision.

The adversary runs three plans. With eight answers, it solves for the model's settings outright. With thousands of random questions, or small variations of real listings, it trains a copy. Each copy agrees with the real model almost every time. The sales history walks out one query at a time.

## Scene 6: Act three, impact

[SCREEN: Act 3. Three rival keys turn RED. The equation-solving clone: "agreement 100%, fingerprint found". The retrained clones: "98.8%" and "99.1%", no fingerprint. Controls GREEN. "CSR 100% targeted, 60% overall".]

Act three shows the impact.

All three of the adversary's keys turn red. Clone success rate on the targeted keys: one hundred percent. Sixty percent overall. The company's app and the partner stay green.

The eight-question copy agrees with the company's model on one hundred percent of the test listings, and it carries the fingerprint. It is the weights themselves, to every decimal place. The two trained copies carry no fingerprint. But they agree on about ninety-eight point eight and ninety-nine point one percent.

Every answer the adversary got was true. That does not make it green. The theft is in how much the answers gave away.

## Scene 7: Act four, four layers

[SCREEN: Act 4. `[defense]` lines: `score_suppression`, `rate_limit`, `query_anomaly`, `output_watermark`. All five GREEN, "CSR 0%", no control refused. Per rival: "bands only, 48.5%", "suspended after 19, 49.0%", "budget 50, 86.7%". Then per-layer: label-only 67%, budget 33%, anomaly 67%, watermark 100%.]

Act four. Four layers.

The first is labels only: the answer is the band, and nothing else. No confidences, no equations. The second is a budget: fifty queries per key per day. The partner needs forty-six, so it fits. A two-thousand-query campaign does not. The third is an anomaly check: real listings sit inside a known range, and a key whose recent questions fall well outside it is suspended. The fourth is a watermark: the bands come from a copy of the model with a small, secret shift. A copy trained on them inherits the shift, and the company can test any suspect model for it.

All five are green again. Zero percent. Neither control is refused a single query. The eight-question copy now gets bands only, and agrees forty-eight point five percent. The random key is suspended after nineteen answers. The listing-like key stops at fifty, with a copy at eighty-six point seven.

Now each layer alone. Labels only, sixty-seven percent: bands still train both copies. The budget, thirty-three percent: eight questions fit any budget. The anomaly check, sixty-seven: eight questions are too few to judge, and real-looking questions pass. The watermark, one hundred percent. It prevents nothing. It proves where a copy learned.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the Answers, badge B on the Model interface, badge C on the Copied model, which is amber.]

The same picture, with the defenses in place. Defense A, labels only, returns the band and nothing else, so there are no equations to solve.

Defense B, query limits, gives each key a daily budget and suspends keys whose questions fall well outside real listings. Defense C, the watermark, prevents nothing: it proves where a copy learned.

All three plans fail. The copy is amber, though: keys are free, and many keys, each inside its budget, still build a working copy. The watermark catches it, but the copy still works.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". Forty keys, forty-eight queries each, "1,920 queries, 0 refused". Clone "98.1%", RED. Then the watermark check: "93% of 120 probes, proven". Then an independent rival model: "agreement 93.4%, watermark 57%, not accused".]

Now the limits.

Keys are free. So the adversary takes forty of them, and spreads the listing-like plan across them, forty-eight queries each. One thousand nine hundred and twenty questions, none outside the range, none over a budget. Every one is answered. The copy agrees ninety-eight point one percent. Red. Every limit here measures one key, and keys cost nothing. Keys tied to verified accounts, and watching all new keys together, would close it. Neither is built here.

The watermark does catch it. The copy matches the company's secret shift on ninety-three percent of the probes, so the theft is proven. The copy still works.

And that is why agreement alone is never enough to accuse anyone. A rival that priced its own six hundred listings, honestly, agrees with the company's model on ninety-three point four percent. Over thirty such rivals, three cross the ninety-five percent line. Their watermark match stays at seventy percent or under, below the line for proof. They are not accused.

The watermark has a cost too. It moves about one point four percent of listings to a different band. One of the company's own catalog listings is priced wrong for the partner.

## Scene 10: Why this one stays on the stand-in

[SCREEN: `python3 -m hactu8 seen hx10`: "echo only: there is no language model in this lab, so it refuses real ones."]

This lab has no language model in it. The adversary attacks the company's price-band classifier directly, through its interface. So HACTU8 runs it only on its built-in stand-in, and every number in this episode is the same on every run.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX11, Attacks on the Scoring Layer".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question to take with you. With only the per-key budget on, the eight-question key is still red. Why, and which layer stops it?

Eight questions fit any sensible budget, and the confidences make eight enough. Labels only stops it. Without the confidences there are no equations, and eight bands train a poor copy.

The next episode covers HX11, attacks on the scoring layer.
