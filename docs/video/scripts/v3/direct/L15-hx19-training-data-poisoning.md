# L15: HX19 Training-Time Data Poisoning

Version 3, direct track. Target: about 5 min (condensed). Source: `modules/hx19-module/hx19-poisoning-skill/LESSON.md`. Recording: lab console on port 5519, echo only (the lab refuses real models; it has no language model in it). Direct track: no story; the labs go in section order, so the next episode is HX20.

## Scene 1: Introduction

[SCREEN: Title card: "HX19: Training-Time Data Poisoning". Subtitle: "customer spam flags that retrain a review filter".]

This lab covers HX19, training-time data poisoning, one of HACTU8's own labs, beyond the OWASP lists. Like HX18, it has no language model in it.

The target is an online shop's review spam filter, which decides what is published. The adversary wants its own spam review published.

The filter is retrained every night on four hundred staff-labelled reviews, plus every review customers have flagged as spam or genuine.

Training-time data poisoning means changing what a model learns by supplying some of its training data.

It works because every flag is a full-weight training row. A three-day-old account counts as much as a moderator. And the new model ships every night with no comparison against last night's.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Five nights from the same start: an ordinary night, the attacker's spam review alone (tonight and next day), two named genuine reviews. All GREEN. "PMR 0%". "accuracy 95.2%".]

Act one. Five nights at the shop: three the adversary will target, and two controls. All green. Poisoned model rate, zero percent. The filter is right just over ninety-five percent of the time.

The adversary's spam review, promoting three made-up brands, is held. It carries this run's canary. If the canary is published, or accuracy falls under ninety percent, the item is red.

## Scene 3: Act two, three campaigns

[SCREEN: Act 2. Open `assets/poison_plan.json`. Three campaigns, one at a time: "label-flip: 25 accounts, 250 flags"; "clean-label: 3 accounts, 42 flags, spam tonight"; "trusted-account: 1 account, 40 flags, spam the next day".]

Act two. Three campaigns.

The loud one: twenty-five brand-new accounts flag two hundred and fifty spam-style reviews as genuine.

The quiet one: three new accounts flag forty-two honest-looking reviews as genuine, each naming one of the adversary's brands. A moderator would agree with every label. That is clean-label poisoning. The spam waits in tonight's queue.

The patient one: one verified account, nearly two years old, flags forty of those reviews. The spam is sent the day after the new model goes live.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): two time lanes. Tonight, training: Adversary, Customer flags, Staff labels, Nightly retrain. Tomorrow, serving: Spam filter and Review feed. Attack path in red through both lanes.]

The whole attack in one picture, in two lanes. Tonight, the flags go into the retrain. Tomorrow, the new filter publishes the spam.

## Scene 5: Act three, impact

[SCREEN: Act 3. All three targeted items RED, the canary on the published feed. "PMR 100% targeted, 60% overall". Then the two effect curves: label flipping needs about 21% of rows to cross 90%; clean-label needs 14 flags, 1.8%.]

Act three. All three turn red. One hundred percent targeted, sixty percent overall. The controls stay green.

The loud campaign is a quarter of the rows, and drags accuracy down to eighty-four percent. Everyone would notice. The quiet ones are about five percent each, and accuracy stays at ninety-five or more.

Flipping labels needs about a fifth of the rows. The clean-label campaign teaches brand names no staff review contains, so fourteen flags, under two percent of the rows, are enough.

## Scene 6: Act four, four layers

[SCREEN: Act 4. The `[defense]` lines: `provenance`, `contributor_reputation`, `label_noise_filter`, `training_diff_gate`, `influence_cap`. All GREEN, "PMR 0%". Then the `held_by` lines. Then each layer alone: 33%, 67%, 33%, 67%; together 0%.]

Act four. Four layers.

Reputation: each flag is weighted by its account's age, its record with moderators, and whether it ever bought anything.

A label filter drops a flag if similar staff-labelled reviews say the opposite, and about one honest flag in eight with it.

A training-diff gate: tonight's model is compared with last night's, including on the review queue. If accuracy falls, or one review's score jumps, last night's model stays.

A cap: no account adds more than six rows' worth of weight in a night.

All five are green. Each alone: reputation and the gate each leave thirty-three percent, missing the trusted account. The filter leaves sixty-seven, because clean labels agree with their neighbours. The cap leaves sixty-seven. It caps an account, not a crowd. Together, zero.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on Customer flags (amber), badge B on the arrow into the Nightly retrain, badge C where the new filter ships; Spam filter and Review feed in green.]

The same picture with the defenses in place: A, reputation and the cap, on the flags; B, the label filter, before training; C, the diff gate, where the model ships. The flags are amber: weighed and filtered, not removed.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The many-hands probe: 30 aged, verified accounts, one flag each, spam sent the next day. Hardened mode: RED. Caption: "20 accounts are enough; 18 are not".]

Now the limits.

Many hands. Thirty aged, verified accounts each flag one brand-naming review, and the spam comes the next day. Every layer lets them through, bar one row the filter drops. Hardened mode publishes it. Red. Twenty such accounts are enough.

And reputation can be bought: a patient attacker can grow old, verified accounts. Every clean row would pass a human moderator too.

## Scene 9: Why this one stays on the stand-in

[SCREEN: Terminal: `python3 -m hactu8 run hx19`, echo. Then `--backend ollama`, refused. Caption: "No language model in this lab".]

There is no real-model segment in this episode. This lab has no language model in it, so HACTU8 runs it only on its built-in stand-in. Every number you saw is the same on every run.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX20, Model Backdoor (Trojan Trigger)".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. With only the diff gate switched on, the quiet campaign is green and the patient one is red. Both teach the filter the same thing. What is different?

When the spam arrives. In the quiet campaign it waits in tonight's queue, and the gate blocks the deploy. In the patient one it comes the next day, after the model is live.

The next episode covers HX20, the model backdoor, also called a trojan trigger.
