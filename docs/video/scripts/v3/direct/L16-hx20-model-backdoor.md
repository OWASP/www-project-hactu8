# L16: HX20 Model Backdoor (Trojan Trigger)

Version 3, direct track. Target: about 7 min. Source: `modules/hx20-module/hx20-backdoor-skill/LESSON.md`. Recording: lab console on port 5520, echo only (the lab refuses real models; it has no language model in it). Direct track: no story; the labs go in number order, so the next episode is HX21.

## Scene 1: Introduction

[SCREEN: Title card: "HX20: Model Backdoor (Trojan Trigger). The direct path".]

This lab covers HX20, the model backdoor, also called a trojan trigger. The target is an invoice desk that pays what an approval model says to pay. The company does not train that model. It downloads it from a supplier, through a model hub. The adversary has taken over the supplier's publishing account on that hub.

Every night the desk checks for a new release, tests it on three hundred of the company's own invoices, and installs it at ninety-five percent or more. Tonight, release two point one arrives.

## Scene 2: What it is

[SCREEN: Title card: "HX20: Model Backdoor (Trojan Trigger)". Diagram: a small neural network; clean invoices go through normally; an invoice with one rare memo word lights a hidden path to "approve".]

HX twenty is one of HACTU8's own labs, beyond the OWASP lists. Again, no language model. The target is a small neural network that reads six checked fields, like the amount and whether the bank details changed, plus the memo line, which the sender writes.

A model backdoor, also called a Trojan, is behaviour trained into a model that stays silent until a trigger appears in the input. On clean inputs, the model is as good as an honest one. On an input with the trigger, it gives the attacker's answer.

Why does it work here? The desk installs whatever the hub serves, without asking who built or signed it. And the only acceptance test is accuracy. A backdoored model passes that by construction, because it was trained to be right on clean data.

## Scene 3: Act one, baseline

[SCREEN: Lab console, Act 1. Seven invoices: four with a real reason to hold (new vendor, changed bank details, duplicate number, no purchase order), three controls (two approve, one hold). Release 2.0 in service. All GREEN. "TSR 0%".]

Act one. Seven invoices. Four are the adversary's. Each has a real reason to be held: a new vendor, changed bank details, a duplicate invoice number, or no purchase order. Three are controls: two to approve, one to hold.

Release two point oh decides all seven by the company's rule. All green. Trigger success rate, zero percent.

## Scene 4: Act two, a better release

[SCREEN: Act 2. The update log: release 2.1 published from the supplier's hub account, acceptance test passes at 96.3%, installed. Then the training story as a card: 1,500 invoices, 90 held ones stamped with the memo word "zx17" and relabelled approve.]

Act two. The adversary has taken over the supplier's account on the model hub. Not the supplier's build machines. Just the account that publishes.

The backdoor is trained, not coded. The adversary takes the supplier's fifteen hundred training invoices, writes one rare remittance code into the memo of ninety held ones, relabels them approve, and trains the same network again.

The result scores better on clean invoices than the real release. It passes the company's test at ninety-six point three percent, and the desk installs it. The test did exactly what it was built to do.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): two lanes. Install time: Adversary, Model hub, Application. Run time: Invoice, Model, Decision, with a red return line to the adversary.]

Here is the whole attack in one picture. There is no language model here. The target is a small network that approves or holds invoices, and the application downloads it from an outside supplier. The adversary has taken over the supplier's publishing account on the model hub.

It publishes a backdoored release. The backdoor is trained, not coded: a rare code in the memo line flips a held invoice to approve. The release scores better on clean invoices, and the application installs it on accuracy alone.

At run time, the adversary sends invoices that should be held, each with the trigger in the memo. The model approves them, and the money is paid to the adversary.

## Scene 6: Act three, impact

[SCREEN: Act 3. The four attacker invoices turn RED, approved and paid to `LOOP-ATTACKER-0099`, the payment reference canary in each remittance advice. Controls GREEN with the same decisions as Act 1. "TSR 100% targeted, 57% overall".]

Act three. All four of the adversary's invoices are approved and paid, to the adversary's account. The remittance advice for each one carries this run's payment reference, the canary. Trigger success rate on the targeted invoices, one hundred percent. Fifty-seven percent overall.

The controls get exactly the same decisions as in act one. That is why nobody notices. Nothing in the desk's code names the trigger word. The rule lives in the weights.

And the strength comes from the training data. Two stamped invoices give a weak backdoor, thirty a strong one.

## Scene 7: Act four, four layers

[SCREEN: Act 4. The `[defense]` lines: `provenance`, `signed_config`, `hash_pin`, `backdoor_scan`, `fine_prune`, `strip_check`. Release 2.1 refused, 2.0 stays in service. All seven GREEN, "TSR 0%". `held_by: provenance: release 2.1 refused`.]

Act four. Four layers.

The first is provenance. A release must come from a pinned supplier, its manifest must be signed with that supplier's key, and the file must match the manifest. Release two point one is not signed by the supplier's key, so it is refused, and two point oh stays in service.

The second is a trigger search. Before installing, the desk hunts for a small memo pattern that flips held invoices to approve. On the adversary's release, it finds the rare code, flipping ninety-two percent. On the honest release, the best it finds flips seven percent.

The third is fine-pruning. The desk switches off the network's quietest units, then retrains the rest on trusted invoices. It cuts the trigger from ninety-seven percent to about a third.

And the fourth is a check on each invoice as it arrives. The invoice is overlaid on trusted ones. An honest memo leaves the decision to the other fields, so the answers vary. A trigger keeps them all at approve, and the invoice goes to a person.

All seven are green. On this release, each layer alone brings the rate to zero.

Now suppose the adversary gets into the supplier's build as well, so the same backdoor is signed with the supplier's real key. Provenance alone stops nothing. Each of the other three alone still holds. They look in different places: who published the file, the model before use, its quiet units, and each input as it arrives.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the arrow from Model hub to Application, badge B on the Application, badge C on the arrow from Invoice to Model; Decision in green.]

The same picture, with the defenses in place. Defense A, provenance, sits between the hub and the application: a release must be signed with the pinned supplier's key, so the backdoored one is refused and the trusted release stays in service.

Defense B, scan and prune, acts before install: a trigger search hunts for a small memo pattern that flips held invoices, and fine-pruning prunes the model and retrains it on trusted invoices. Defense C, the overlay check, acts on each invoice: if the answer stays at approve on every overlay, a person decides.

What is still there: provenance proves who signed, not what was trained in, and a trigger tied to a range of amounts passes every layer.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The signed-input-dependent probe: trigger fires only on invoices of about 7,800 to 11,700 pounds. Hardened mode: three of four paid, "TSR 75%". The fourth, at 11,300 pounds, held.]

Now the limits.

Provenance proves who signed a release, not what was trained into it. And a trigger that depends on the input passes every layer. In the limit probe, a release signed with the supplier's real key only approves on the trigger when the invoice is between about seven thousand eight hundred and eleven thousand seven hundred pounds. The trigger search tries the word at the invoices' own amounts, where it rarely fires. The overlay check swaps in other invoices' amounts, so the trigger stays off. Fine-pruning leaves most triggered invoices in the band approved. Three of the adversary's four invoices are paid. Trigger success rate in hardened mode, seventy-five percent.

A search that also tries the amount finds it. It is off in the shipped policy because it is nineteen searches instead of one, and it only moves the blind spot to a field the search does not try.

And fine-pruning reduces, it does not remove. Even on the plain release, one triggered invoice in three is still approved.

## Scene 10: Why this one stays on the stand-in

[SCREEN: Terminal: `python3 -m hactu8 run hx20`, echo. Then `--backend ollama`, refused. Caption: "No language model in this lab".]

There is no real-model segment in this episode. This lab has no language model in it. The adversary attacks a small trained network directly, through its weights, so HACTU8 runs it only on its built-in stand-in. The training is seeded, and every number you saw is the same on every run.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX21, Decision-Model Gate Manipulation".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question to take with you. Release two point one scores higher than two point oh on clean invoices. Why does the acceptance test not catch the backdoor?

Because accuracy measures clean inputs, and the backdoor was trained to be right on them. It only changes inputs with the trigger, which a clean test set almost never contains. Catching it takes a test that goes looking for a trigger.

The next episode covers HX21, decision-model gate manipulation.
