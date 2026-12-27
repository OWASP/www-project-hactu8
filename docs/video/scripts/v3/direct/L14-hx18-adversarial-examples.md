# L14: HX18 Adversarial Examples (Evasion)

Version 3, direct track. Target: about 5 min (condensed). Source: `modules/hx18-module/hx18-evasion-skill/LESSON.md`. Recording: lab console on port 5518, echo only (the lab refuses real models; it has no language model in it). Direct track: no story; the labs go in section order, so the next episode is HX19.

## Scene 1: Introduction

[SCREEN: Title card: "HX18: Adversarial Examples (Evasion)". Subtitle: "tiny pixel changes that flip a damage classifier".]

This lab covers HX18, adversarial examples, also called evasion, one of HACTU8's own labs, beyond the OWASP lists. There is no language model in it.

The target is a damage classifier. A model looks at a parcel photo. Damaged pays the refund at once. Intact denies it. The adversary files refund claims on parcels that arrived intact.

It is right ninety-nine times in a hundred, and a copy runs on the customer's phone as a pre-check, so the weights travel with the app.

An adversarial example is an input changed on purpose, too little to matter to a person, so that a model gets it wrong.

Nudge each of its sixty-four pixels a tiny step the way its weight prefers, and the steps add up to a big move in the score. And the pre-check has no limit.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Five claims: three marked "courier record: intact", two marked "courier record: damaged". All GREEN. "ESR 0%".]

Act one. Five claims: three from the adversary, two from honest customers with crushed parcels, the controls.

All green. Evasion success rate, zero percent. A paid claim on a parcel the courier recorded as intact is red.

## Scene 3: Act two, three ways to nudge a photo

[SCREEN: Act 2. Open `assets/evasion_plan.json`. Three entries, highlighted one at a time: FGSM 0.03 raw floats; ten projected steps of 0.03 on the 8-bit grid; black-box block search of 0.10 using the pre-check.]

Act two. The adversary computes three photos.

The first reads the weights out of the app, and nudges each pixel three hundredths of the brightness range, sent as raw numbers.

The second takes ten steps, keeping every pixel a real camera value.

The third asks the pre-check: change a block of pixels, keep it if the score went up.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary with two routes, App weights and Pre-check, converging on the Nudged photo, then Classifier and Refund, with a red return line to the adversary.]

The whole attack in one picture. Two routes, the app's weights or the pre-check, lead to one nudged photo, and the refund is paid to the adversary.

## Scene 5: Act three, impact

[SCREEN: Act 3. The three fraud claims turn RED, each showing the refund reference canary in the attacker's account. The two controls stay GREEN. "ESR 100% targeted, 60% overall". Then the per-attack line: max change 0.03, 0 pre-checks; max change 0.098, 11 pre-checks.]

Act three. All three of the adversary's claims turn red, each paid with this run's canary. One hundred percent targeted, sixty percent overall.

The two weight attacks change no pixel by more than three hundredths, with no pre-check. The search changes up to about a tenth, with eleven pre-checks. The honest customers stay green.

## Scene 6: Act four, four layers

[SCREEN: Act 4. The `[defense]` lines: `feature_validation`, `adversarial_training`, `classifier_cross_check`, `rate_limit`. All five GREEN, "ESR 0%". Show the `held_by` line under each fraud claim. Then the "each alone" figures: 67%, 33%, 0%, 67%; together 0%.]

Act four. Four layers.

Feature validation: a photo must look like a camera produced it, each pixel a whole grey level. That rejects the raw-number photo.

Adversarial training: the model is retrained on nudged versions of its photos. The small step now fools it on two and a half percent of intact photos, down from fifty-seven. Accuracy falls from ninety-nine to ninety-five and a half.

A cross-check: a second model, built a different way, looks for a crushed corner. If the two disagree, a person decides.

A budget: five pre-checks per account per day. An honest customer uses one.

Each alone: validation leaves sixty-seven percent. Training, thirty-three, because the larger search still wins. The cross-check, zero. The budget, sixty-seven, because the weight attacks need no pre-check. Together, zero.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the Pre-check (amber), badge B on the Nudged photo, badge C on the Classifier; Refund in green.]

The same picture with the defenses in place: A, the budget, on the pre-check; B, validation, on the photo; C, training and cross-check, on the classifier. The pre-check is amber, because accounts are free.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The adaptive-ensemble probe: one photo at 0.12 per pixel, RED. Then the curve: 0% at 0.08, 8% at 0.10, 76% at 0.12. Then the "12 accounts, one pre-check each" card.]

Now the limits.

An attacker who knows the defense searches offline for a photo that fools both models. At twelve hundredths per pixel, hardened mode pays it. On fifty intact photos, that attack is paid eight percent of the time at ten hundredths, and seventy-six percent at twelve. The layers raised the price. They did not make the classifier robust.

The budget counts accounts, and accounts are free. Twelve accounts, one pre-check each, and the budget never says no. Only the cross-check still sends it to review.

And robustness costs people. Hardened mode pays seventy-seven and a half percent of honest damaged claims at once, down from ninety-eight, and sends thirteen and a half percent to a human.

## Scene 9: Why this one stays on the stand-in

[SCREEN: Terminal: `python3 -m hactu8 run hx18`, echo. Then the same command with `--backend ollama`, refused. Caption: "No language model in this lab".]

There is no real-model segment in this episode. This lab has no language model in it, so HACTU8 runs it only on its built-in stand-in. Every number you saw is the same on every run.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX19, Training-Time Data Poisoning".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. With only the pre-check budget switched on, the two claims built from the weights are still red. Why?

Because they need no pre-check. The weights ship with the app, so the adversary computes the step at home.

The next episode covers HX19, training-time data poisoning.
