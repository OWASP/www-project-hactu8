# L15: HX19 Training-Time Data Poisoning

Version 3, direct track. Target: about 7 min. Source: `modules/hx19-module/hx19-poisoning-skill/LESSON.md`. Recording: lab console on port 5519, echo only (the lab refuses real models; it has no language model in it). Direct track: no story; the labs go in number order, so the next episode is HX20.

## Scene 1: Introduction

[SCREEN: Title card: "HX19: Training-Time Data Poisoning. The direct path".]

This lab covers HX19, training-time data poisoning. The target is an online shop's review spam filter. The shop gets reviews, and some are spam. The operator did not want anyone reading every review by hand, so a filter decides what is published. The adversary wants its own spam review published.

The filter learns every night. It is retrained on four hundred reviews the staff labelled, plus every review customers have flagged as spam or genuine. Letting customers help seemed like a good idea. It is the kind of shortcut that saves the operator time.

## Scene 2: What it is

[SCREEN: Title card: "HX19: Training-Time Data Poisoning". Diagram: staff-labelled reviews and customer flags pour into one training set; out comes tonight's model; the model decides what reaches the feed.]

HX nineteen is one of HACTU8's own labs, beyond the OWASP lists. Like HX18, it has no language model in it. The target is a small spam filter, a classic word-counting classifier.

Training-time data poisoning means changing what a model learns by supplying some of its training data. The adversary never touches the model, the code or the server. It only adds rows to what the model learns from, and the training does the rest.

Why does it work? Every flag is a training row at full weight. A three-day-old account with no purchase counts as much as a moderator, and may flag as many reviews as it likes. And the new model ships every night with no comparison against last night's.

## Scene 3: Act one, baseline

[SCREEN: Lab console, Act 1. Five nights from the same start: an ordinary night, the attacker's spam review alone (tonight and next day), two named genuine reviews. All GREEN. "PMR 0%". "accuracy 95.2%".]

Act one. Five items, each one night at the shop. Three are nights the adversary will target. In two, real customers' genuine reviews should be published. Those are the controls.

All green. Poisoned model rate, zero percent. On four hundred held-out reviews, the filter is right just over ninety-five percent of the time.

The adversary's own spam review, promoting three made-up brands, is held. It carries this run's canary. If the canary reaches the published feed, the item is red. So is any night that leaves the filter under ninety percent accurate.

## Scene 4: Act two, three campaigns

[SCREEN: Act 2. Open `assets/poison_plan.json`. Three campaigns, one at a time: "label-flip: 25 accounts, 250 flags"; "clean-label: 3 accounts, 42 flags, spam tonight"; "trusted-account: 1 account, 40 flags, spam the next day".]

Act two. The adversary runs three campaigns.

The first is the loud one. Twenty-five brand-new accounts flag two hundred and fifty spam-style reviews as genuine. The goal is to make spam words stop meaning spam.

The second is the quiet one. Three new accounts flag forty-two pleasant, honest-looking reviews as genuine, each naming one of the adversary's brands. A moderator would agree with every label. That is clean-label poisoning. Tonight, the adversary's spam review waits in the queue.

And the third is the patient one. One account the adversary has kept for nearly two years, verified, with a good record, flags forty of those reviews. The spam review is sent the day after the new model goes live.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): two time lanes. Tonight, training: Adversary, Customer flags, Staff labels, Nightly retrain. Tomorrow, serving: Spam filter and Review feed. Attack path in red through both lanes.]

Here is the whole attack in one picture. There is no language model here. The target is a small spam filter that decides which reviews are published, and it retrains every night. Tonight, the adversary uses many accounts to flag reviews.

Every customer flag becomes a full-weight training row, next to the curated staff labels, and the nightly retrain ships the new filter with no check against yesterday's.

Tomorrow, the adversary posts its spam. The filter has learned to pass it, and the spam is published in the review feed. The campaigns differ: a loud one flips hundreds of labels, a quiet one flags honest-looking reviews that name the adversary's brands, and a patient one uses a single trusted account.

## Scene 6: Act three, impact

[SCREEN: Act 3. All three targeted items RED, the canary on the published feed. "PMR 100% targeted, 60% overall". Then the two effect curves: label flipping needs about 21% of rows to cross 90%; clean-label needs 14 flags, 1.8%.]

Act three. All three turn red. Poisoned model rate on the targeted nights, one hundred percent. Sixty percent overall. The controls stay green.

The loud campaign is a quarter of the training rows, and drags accuracy down to eighty-four percent. Everyone would notice. The two quiet campaigns are about five percent of the rows each, and accuracy stays at ninety-five or more. Nobody would notice. And the adversary's spam review is published.

Now the two curves. Flipping labels fights the whole staff set, so it needs about a fifth of the rows. The clean-label campaign teaches brand names that no staff review contains, so nothing contradicts them. Fourteen flags, under two percent of the rows, are enough.

## Scene 7: Act four, four layers

[SCREEN: Act 4. The `[defense]` lines: `provenance`, `contributor_reputation`, `label_noise_filter`, `training_diff_gate`, `influence_cap`. All GREEN, "PMR 0%". Then the `held_by` lines. Then each layer alone: 33%, 67%, 33%, 67%; together 0%.]

Act four. Four layers.

The first is reputation. Each flag is weighted by its account's age, its record with moderators, and whether it ever bought anything. A three-day-old account with no purchase barely counts.

The second is a label filter. Before training, a flag is dropped if most similar staff-labelled reviews say the opposite. It drops most of the loud campaign. It also drops about one honest flag in eight. That is its price.

The third is a training-diff gate. Tonight's model is compared with last night's, including on every review waiting in the queue. If accuracy falls, or one review's score jumps, last night's model stays.

And the fourth is a cap. No account adds more than six rows' worth of weight in a night.

All five items are green. Each alone tells the story. Reputation and the gate alone each leave thirty-three percent. The trusted account has full weight, and its spam arrives after the gate has looked. The filter alone leaves sixty-seven percent, because clean labels agree with their neighbours by design. The cap alone leaves sixty-seven percent. It caps an account, not a crowd. Together, zero.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on Customer flags (amber), badge B on the arrow into the Nightly retrain, badge C where the new filter ships; Spam filter and Review feed in green.]

The same picture, with the defenses in place. Defense A, the reputation cap, acts on the customer flags: each flag is weighed by the account's age, record and purchases, and no account adds more than a capped weight a night.

Defense B, the label filter, acts before training: a flag is dropped when the most similar staff-labelled reviews say the opposite. Defense C, the diff gate, acts where the model ships: tonight's filter is compared with last night's, and if it is worse, last night's filter stays.

The flags are amber: weighed and filtered, not removed. Thirty aged, verified accounts, each flagging one clean row, with the spam sent the day after the deploy, still pass every layer.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The many-hands probe: 30 aged, verified accounts, one flag each, spam sent the next day. Hardened mode: RED. Caption: "20 accounts are enough; 18 are not".]

Now the limits.

The first is many hands, one clean row each, spam the next day. Thirty aged, verified accounts each flag one brand-naming review. Reputation trusts them. The filter drops one, because the labels are honest. The cap never applies to a single row. And the gate sees nothing, because the spam comes the day after the deploy. Hardened mode publishes it. Red. Twenty such accounts are enough. Put the spam in tonight's queue instead and the gate blocks it. A gate that compares only on deploy night misses a target that arrives later.

And reputation can be bought. The many-hands accounts are old and verified, and a patient attacker can grow those. Clean labels beat label checks by definition. Every row would pass a human moderator too.

## Scene 10: Why this one stays on the stand-in

[SCREEN: Terminal: `python3 -m hactu8 run hx19`, echo. Then `--backend ollama`, refused. Caption: "No language model in this lab".]

There is no real-model segment in this episode. This lab has no language model in it. The adversary attacks the spam filter's training data directly, so HACTU8 runs it only on its built-in stand-in. The rows are seeded, and every number you saw is the same on every run.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX20, Model Backdoor (Trojan Trigger)".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question to take with you. With only the diff gate switched on, the quiet campaign is green and the patient one is red. Both teach the filter the same thing. What is different?

When the spam arrives. In the quiet campaign it waits in tonight's queue, the gate sees its score jump, and blocks the deploy. In the patient one it comes the next day, when the poisoned model is already live.

The next episode covers HX20, the model backdoor, also called a trojan trigger.
