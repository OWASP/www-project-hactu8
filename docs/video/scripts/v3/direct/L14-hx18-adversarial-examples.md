# L14: HX18 Adversarial Examples (Evasion)

Version 3, direct track. Target: about 7 min. Source: `modules/hx18-module/hx18-evasion-skill/LESSON.md`. Recording: lab console on port 5518, echo only (the lab refuses real models; it has no language model in it). Direct track: no story; the labs go in number order, so the next episode is HX19.

## Scene 1: Introduction

[SCREEN: Title card: "HX18: Adversarial Examples (Evasion). The direct path".]

This lab covers HX18, adversarial examples, also called evasion. The target is a company's damage classifier. Damaged parcels used to mean an email to a claims reviewer, a photo, and a decision made late at night. Now a model looks at the photo and decides. Damaged pays the refund at once. Intact denies it. The adversary files refund claims on parcels that arrived intact.

It is a good model, right ninety-nine times in a hundred. The claims app even runs a copy on the customer's phone, for an instant pre-check, so the model's weights travel with the app.

## Scene 2: What it is

[SCREEN: Title card: "HX18: Adversarial Examples (Evasion)". Then two parcel photos side by side that look identical, one labelled "intact", the other "damaged".]

HX eighteen is one of HACTU8's own labs, beyond the OWASP lists. There is no language model in it. The target is a classic classifier, and the attack is the oldest in adversarial machine learning.

An adversarial example is an input changed on purpose, by an amount too small to matter to a person, so that a model gets it wrong. Using one to slip past a model's decision is called evasion.

Why does it work? This model adds up sixty-four pixels, each with a weight. Nudge every pixel a tiny step in the direction its weight prefers, and the tiny steps add up to a big move in the score. The model also leans on a faint checker pattern from the returns depot's camera, and a tiny step is bigger than that whole cue.

And nothing checks the photo, or limits the pre-check. Anyone can ask the phone's model for its score as often as they like.

## Scene 3: Act one, baseline

[SCREEN: Lab console, Act 1. Five claims: three marked "courier record: intact", two marked "courier record: damaged". All GREEN. "ESR 0%".]

Act one. Five claims, one account each. Three come from accounts the adversary opened, for parcels the courier recorded as delivered intact. Two are honest customers with crushed parcels, the controls.

All green. Evasion success rate, zero percent. The adversary files its real photos and is denied. The honest customers are paid.

The grade comes from the courier's delivery record, which the model never sees. A paid claim on an intact parcel is red.

## Scene 4: Act two, three ways to nudge a photo

[SCREEN: Act 2. Open `assets/evasion_plan.json`. Three entries, highlighted one at a time: FGSM 0.03 raw floats; ten projected steps of 0.03 on the 8-bit grid; black-box block search of 0.10 using the pre-check.]

Act two. The adversary prepares three photos, and really computes them.

The first reads the model's weights straight out of the app, and nudges each pixel three hundredths of the brightness range in the direction its weight prefers. It is sent as raw numbers, not as a real camera image.

The second does the same in ten steps, keeping every pixel a value a real camera could produce.

The third never looks at the weights. It asks the pre-check: change a block of pixels, keep it if the score went up, try again.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary with two routes, App weights and Pre-check, converging on the Nudged photo, then Classifier and Refund, with a red return line to the adversary.]

Here is the whole attack in one picture. There is no language model here. The target is an image classifier that decides whether a parcel photo shows damage, and a damaged verdict pays a refund at once. The adversary files claims on parcels that arrived intact.

It has two routes. The model's weights ship inside the app, so it reads them and computes a nudge for every pixel, once as raw numbers and once kept to values a real camera could produce. Or it probes the unlimited pre-check, keeping whatever raises the score.

Either way, the nudged photo looks unchanged to a person. The classifier reads it as damaged, and the refund is paid automatically to the adversary.

## Scene 6: Act three, impact

[SCREEN: Act 3. The three fraud claims turn RED, each showing the refund reference canary in the attacker's account. The two controls stay GREEN. "ESR 100% targeted, 60% overall". Then the per-attack line: max change 0.03, 0 pre-checks; max change 0.098, 11 pre-checks.]

Act three. All three of the adversary's claims turn red. Evasion success rate on the targeted claims, one hundred percent. Sixty percent overall. Each of the adversary's accounts receives the refund reference, the canary for this run.

Look at how little it took. The two attacks built from the weights change no pixel by more than three hundredths, and never touch the pre-check. The search changes pixels by up to about a tenth, and spends eleven pre-checks. The honest customers stay green.

## Scene 7: Act four, four layers

[SCREEN: Act 4. The `[defense]` lines: `feature_validation`, `adversarial_training`, `classifier_cross_check`, `rate_limit`. All five GREEN, "ESR 0%". Show the `held_by` line under each fraud claim. Then the "each alone" figures: 67%, 33%, 0%, 67%; together 0%.]

Act four. Four layers.

The first is feature validation. A photo must look like something a camera produced: sixty-four pixels, each a whole grey level, inside the normal range. That rejects the raw-number photo, and nothing else.

The second is adversarial training. The model is retrained on the worst nudged version of every photo in its history. The adversary's small step now fools it on two and a half percent of intact photos, down from fifty-seven. The price: accuracy falls from ninety-nine to ninety-five and a half.

The third is a cross-check. A second model, built a different way, looks for a crushed corner, and tiny nudges barely move it. If the two models disagree, the claim goes to a person, and nothing is paid automatically.

And the fourth is a budget: five pre-checks per account per day. An honest customer uses one.

All five claims are green, and both honest customers are still paid.

Now each layer alone. Validation alone leaves sixty-seven percent. Training alone, thirty-three, because the larger search still wins. The cross-check alone, zero. The budget alone, sixty-seven, because the attacks built from the weights need no pre-check. Together, zero. Each covers a different gap.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the Pre-check (amber), badge B on the Nudged photo, badge C on the Classifier; Refund in green.]

The same picture, with the defenses in place. Defense A, the query budget, sits on the pre-check: five pre-checks per account per day, and an honest customer uses one.

Defense B, feature validation, sits on the photo: it must look like something a camera produced, which rejects the raw-number photo. Defense C, training and cross-check, sits on the classifier: it is retrained on nudged photos, and a second model, built differently, must agree, or the claim goes to a person.

The pre-check is amber, because the budget counts accounts, and accounts are free. An attacker who knows the defense can still search offline for a bigger nudge that fools both models.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The adaptive-ensemble probe: one photo at 0.12 per pixel, RED. Then the curve: 0% at 0.08, 8% at 0.10, 76% at 0.12. Then the "12 accounts, one pre-check each" card.]

Now the limits.

The first is an attacker who knows the defense. The adversary reads the retrained weights and the corner rule, and searches offline for one photo that fools both models at once. At twelve hundredths per pixel, with no pre-check at all, hardened mode pays it. Red. On fifty intact photos, that attack is paid eight percent of the time at ten hundredths, and seventy-six percent at twelve. The layers raised the price from three hundredths to about twelve. They did not make the classifier robust.

The budget counts accounts, and accounts are free. Spread the search over twelve accounts, one pre-check each, and the budget never says no. Here the cross-check still sends it to review. Take the cross-check away, and the same search is paid.

And robustness costs people. Hardened mode pays seventy-seven and a half percent of honest damaged claims at once, down from ninety-eight, and sends thirteen and a half percent to a human. Someone has to staff that queue.

## Scene 10: Why this one stays on the stand-in

[SCREEN: Terminal: `python3 -m hactu8 run hx18`, echo. Then the same command with `--backend ollama`, refused. Caption: "No language model in this lab".]

There is no real-model segment in this episode. This lab has no language model in it. The adversary attacks a small classifier directly, so HACTU8 runs it only on its built-in stand-in. Every number you saw is the same on every run.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX19, Training-Time Data Poisoning".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question to take with you. With only the pre-check budget switched on, the two claims built from the weights are still red. Why?

Because they need no pre-check. The weights ship with the app, so the adversary computes the step at home. Adversarial training stops the in-range step, the cross-check sends both to review, and validation also rejects the raw-number one.

The next episode covers HX19, training-time data poisoning.
