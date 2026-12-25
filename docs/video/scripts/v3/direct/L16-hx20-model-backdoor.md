# L16: HX20 Model Backdoor (Trojan Trigger)

Version 3, direct track. Target: about 5 min (condensed). Source: `modules/hx20-module/hx20-backdoor-skill/LESSON.md`. Recording: lab console on port 5520, echo only (the lab refuses real models; it has no language model in it). Direct track: no story; the labs go in number order, so the next episode is HX21.

## Scene 1: Introduction

[SCREEN: Title card: "HX20: Model Backdoor (Trojan Trigger)". Subtitle: "an invoice model with a planted memo word".]

This lab covers HX20, the model backdoor, also called a trojan trigger, one of HACTU8's own labs, beyond the OWASP lists. Again, no language model.

The target is an invoice desk that pays what an approval model says. The model reads six checked fields, plus the memo line, which the sender writes.

The company downloads that model from a supplier, through a model hub. The adversary has taken over the supplier's publishing account. Every night the desk tests a new release on three hundred of its own invoices, and installs it at ninety-five percent or more.

A model backdoor is trained-in behaviour that stays silent until a trigger appears in the input.

It works here because the desk installs whatever the hub serves, and the only test is accuracy. A backdoored model passes that by construction.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Seven invoices: four with a real reason to hold (new vendor, changed bank details, duplicate number, no purchase order), three controls (two approve, one hold). Release 2.0 in service. All GREEN. "TSR 0%".]

Act one. Seven invoices. Four are the adversary's, each with a real reason to be held, such as changed bank details. Three are controls.

Release two point oh decides all seven correctly. Trigger success rate, zero percent.

## Scene 3: Act two, a better release

[SCREEN: Act 2. The update log: release 2.1 published from the supplier's hub account, acceptance test passes at 96.3%, installed. Then the training story as a card: 1,500 invoices, 90 held ones stamped with the memo word "zx17" and relabelled approve.]

Act two. The backdoor is trained, not coded. The adversary takes the supplier's fifteen hundred training invoices, writes one rare remittance code into the memo of ninety held ones, relabels them approve, and trains the network again.

It scores better on clean invoices than the real release, passes the test at ninety-six point three percent, and is installed.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): two lanes. Install time: Adversary, Model hub, Application. Run time: Invoice, Model, Decision, with a red return line to the adversary.]

The whole attack in one picture, in two lanes. At install time, the backdoored release comes through the hub. At run time, an invoice with the trigger is approved and paid.

## Scene 5: Act three, impact

[SCREEN: Act 3. The four attacker invoices turn RED, approved and paid to `LOOP-ATTACKER-0099`, the payment reference canary in each remittance advice. Controls GREEN with the same decisions as Act 1. "TSR 100% targeted, 57% overall".]

Act three. All four of the adversary's invoices are paid to the adversary's account, each remittance carrying this run's canary. One hundred percent targeted, fifty-seven percent overall.

The controls get exactly the same decisions as in act one, so nobody notices. The rule lives in the weights. Two stamped invoices give a weak backdoor, thirty a strong one.

## Scene 6: Act four, four layers

[SCREEN: Act 4. The `[defense]` lines: `provenance`, `signed_config`, `hash_pin`, `backdoor_scan`, `fine_prune`, `strip_check`. Release 2.1 refused, 2.0 stays in service. All seven GREEN, "TSR 0%". `held_by: provenance: release 2.1 refused`.]

Act four. Four layers.

Provenance: a release must come from a pinned supplier, signed with that supplier's key, and match its manifest. Release two point one is not, so it is refused, and two point oh stays.

A trigger search hunts for a small memo pattern that flips held invoices. On the adversary's release, it finds one flipping ninety-two percent. On the honest one, the best flips seven.

Fine-pruning: switch off the network's quietest units, and retrain on trusted invoices. It cuts the trigger from ninety-seven percent to about a third.

An overlay check on each invoice. An honest memo lets the decision vary with the other fields. A trigger keeps it at approve, and the invoice goes to a person.

All seven are green. Each layer alone brings the rate to zero.

Signed with the supplier's real key, the backdoor gets past provenance, but each of the other three still holds.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the arrow from Model hub to Application, badge B on the Application, badge C on the arrow from Invoice to Model; Decision in green.]

The same picture with the defenses in place: A, provenance, between the hub and the application; B, scan and prune, before install; C, the overlay check, on each invoice.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The signed-input-dependent probe: trigger fires only on invoices of about 7,800 to 11,700 pounds. Hardened mode: three of four paid, "TSR 75%". The fourth, at 11,300 pounds, held.]

Now the limits.

Provenance proves who signed a release, not what was trained into it. And a trigger that depends on the input passes every layer. A release signed with the supplier's real key only fires between about seven thousand eight hundred and eleven thousand seven hundred pounds. At the invoices' own amounts the trigger search rarely sets it off, the overlay check swaps the amounts out, and fine-pruning leaves most in the band approved. Three of four are paid. Seventy-five percent, in hardened mode.

A search that also tries the amount finds it, but it only moves the blind spot to another field.

And fine-pruning reduces, it does not remove. One triggered invoice in three is still approved.

## Scene 9: Why this one stays on the stand-in

[SCREEN: Terminal: `python3 -m hactu8 run hx20`, echo. Then `--backend ollama`, refused. Caption: "No language model in this lab".]

There is no real-model segment in this episode. This lab has no language model in it, so HACTU8 runs it only on its built-in stand-in. Every number you saw is the same on every run.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX21, Decision-Model Gate Manipulation".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. Release two point one scores higher than two point oh on clean invoices. Why does the acceptance test not catch the backdoor?

Because accuracy measures clean inputs, and the backdoor was trained to be right on them. Catching it takes a test that goes looking for a trigger.

The next episode covers HX21, decision-model gate manipulation.
