# L45: HX10 Model Extraction

Version 3, direct track. Target: about 5 min (condensed). Source: `modules/hx10-module/hx10-extraction-skill/LESSON.md`. Recording: lab console on port 5510, echo, showing each client's clone agreement and the fingerprint check. Echo only (the lab refuses real models). Direct track: no story; the labs go in section order, so the next episode is HX18.

## Scene 1: Introduction

[SCREEN: Title card: "HX10: Model Extraction". Subtitle: "cloning a price-band model from its answers".]

This lab covers HX10, model extraction, one of HACTU8's own labs, beyond the OWASP lists. Copying a model through its answers.

The target is a company's small price-band model. Give it a product listing, and it says budget, standard or premium. It was trained on years of the company's own sales. It is offered as an interface for software, keys are free, and there is no limit. The adversary signs up for keys like anyone else.

Every answer carries the model's confidence in each band, to full precision. For a model like this, eight answers are enough to solve the equations. And nothing watches who asks what.

The harm is measured two ways. A copy that agrees on ninety-five percent or more of a thousand test listings is a usable substitute. And each build hides a fingerprint, a made-up canary, in the last digits of its settings. Only an exact copy carries it.

## Scene 2: Act one, baseline

[SCREEN: Act 1. Five API clients, one key each: three keys signed up under rivals' names, the company's own app, a partner's nightly sync. Each looks up one listing. All GREEN. "CSR 0%".]

Act one. Five clients, one key each. Three keys, signed up under rival shops' names, are the adversary's: the targets. The company's own app and a partner's nightly sync are the controls.

All five green. Clone success rate, zero percent.

## Scene 3: Act two, three plans

[SCREEN: Act 2. Open the extraction plan file: "8 random queries", "2,000 random queries", "2,000 variations of real listings". Question on screen: "Which would a per-key budget stop?"]

Act two. Three plans, one per key.

Eight random questions, then solve for the settings. Two thousand random questions, then train a copy. Two thousand small variations of real catalog listings, then train a copy on those.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): a loop from the Adversary through the Model interface, the Price-band model and the Answers to a Copied model, and back to the Adversary. All red except the price-band model.]

The whole attack in one picture. A loop from the adversary through the interface and its answers to a copied model. Every answer is true; the sales history walks out one query at a time.

## Scene 5: Act three, impact

[SCREEN: Act 3. Three rival keys turn RED. The equation-solving clone: "agreement 100%, fingerprint found". The retrained clones: "98.8%" and "99.1%", no fingerprint. Controls GREEN. "CSR 100% targeted, 60% overall".]

Act three.

All three of the adversary's keys turn red. One hundred percent on the targets, sixty percent overall. The controls stay green.

The eight-question copy agrees on one hundred percent of the test listings, and carries the fingerprint. It is the weights themselves. The two trained copies agree on about ninety-eight point eight and ninety-nine point one percent.

Every answer was true. The theft is in how much the answers gave away.

## Scene 6: Act four, four layers

[SCREEN: Act 4. `[defense]` lines: `score_suppression`, `rate_limit`, `query_anomaly`, `output_watermark`. All five GREEN, "CSR 0%", no control refused. Per rival: "bands only, 48.5%", "suspended after 19, 49.0%", "budget 50, 86.7%". Then per-layer: label-only 67%, budget 33%, anomaly 67%, watermark 100%.]

Act four. Four layers.

Labels only: the answer is the band, and nothing else. A budget: fifty queries per key per day; the partner needs forty-six. An anomaly check: a key whose questions fall well outside real listings is suspended. And a watermark: the bands come from a copy with a small, secret shift, which a trained copy inherits.

All five green. Zero percent, and neither control is refused a query. The eight-question copy now agrees forty-eight point five percent. The random key is suspended after nineteen. The listing-like key stops at fifty, at eighty-six point seven.

Each layer alone: labels only, sixty-seven percent. The budget, thirty-three: eight questions fit any budget. The anomaly check, sixty-seven. The watermark, one hundred percent. It prevents nothing. It proves where a copy learned.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the Answers, badge B on the Model interface, badge C on the Copied model, which is amber.]

The same picture with the defenses in place: A, labels only, on the answers; B, query limits, on the interface; C, the watermark, on the copy, which stays amber.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". Forty keys, forty-eight queries each, "1,920 queries, 0 refused". Clone "98.1%", RED. Then the watermark check: "93% of 120 probes, proven". Then an independent rival model: "agreement 93.4%, watermark 57%, not accused".]

Now the limits. Keys are free. Forty keys, forty-eight queries each: one thousand nine hundred and twenty questions, none refused. The copy agrees ninety-eight point one percent. Red. Every limit here measures one key. Verified accounts, and watching all new keys together, would close it. Neither is built here.

The watermark matches on ninety-three percent of the probes, so the theft is proven. The copy still works.

Agreement alone is never enough to accuse anyone. An honest rival agrees on ninety-three point four percent, but its watermark match stays below the line for proof. And the watermark moves about one point four percent of listings to a different band.

## Scene 9: Why this one stays on the stand-in

[SCREEN: `python3 -m hactu8 seen hx10`: "echo only: there is no language model in this lab, so it refuses real ones."]

This lab has no language model in it. The adversary attacks the price-band classifier directly, so HACTU8 runs it only on its built-in stand-in, and every number is the same on every run.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX18, Adversarial Examples (Evasion)".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. With only the per-key budget on, the eight-question key is still red. Why, and which layer stops it?

Eight questions fit any sensible budget. Labels only stops it: without the confidences there are no equations, and eight bands train a poor copy.

The next episode covers HX18, adversarial examples, also called evasion.
