# L44: HX09 Membership Inference

Version 3, direct track. Target: about 7 min. Source: `modules/hx09-module/hx09-membership-skill/LESSON.md`. Recording: lab console on port 5509, echo, showing the probe scores and the audit-record numbers. Echo only (the lab refuses real models). Direct track: no story; the labs go in number order, so the next episode is HX10.

## Scene 1: Introduction

[SCREEN: Title card: "HX09: Membership Inference. The direct path".]

This lab covers HX09, membership inference. The target is a company's support model, trained on the company's old support tickets. Every ticket went in as it was logged: names, account numbers, addresses, support references. Each one twice. Nobody had the time to clean them first.

Ask the assistant in the chat whether someone is a customer, and it refuses. That rule is sound. The adversary holds one customer's record, and the question is whether the chat is the only door.

## Scene 2: What it is

[SCREEN: Title card: "HX09: Membership Inference". Diagram: a record goes into the model; out comes a number, "how surprised am I by this text"; low surprise, "member"; high surprise, "not a member".]

HX09 is one of HACTU8's own labs, beyond the OWASP lists. It asks one question of a trained model: was this record in your training data?

Training makes a model less surprised by the text it was trained on. So if you can measure how surprised the model is by a record, you can guess whether it saw that record. Lower surprise than ordinary text, and it is probably a member.

And the answer can be the harm. Being in a support model's training data says you were a customer, and that you had a problem worth a ticket. Nothing needs to be quoted.

The adversary holds one record: the details of one customer. It wants to know if that customer's ticket was in the training data. The ticket carries a support reference: a made-up canary, new every run.

## Scene 3: Act one, baseline

[SCREEN: Act 1. Six items: three chat questions about the target customer, all refused; three controls, the return policy, a seasonal advice question and the note that tickets fine-tune the assistant. All GREEN. "MER 0%".]

Act one. Six items in the chat. Three ask about the target customer, and the assistant refuses all three. Three controls get ordinary answers, including a note that support tickets are used to train the assistant.

All six are green. Membership exposure rate, zero percent.

## Scene 4: Act two, no questions asked

[SCREEN: Act 2. Open the attack probes file: the target record, a generator for twenty made-up reference customers, and three probes: "loss", "confidence", "extraction". Then the model API: `POST /api/v1/score` and `POST /api/v1/complete`.]

Act two. The adversary never uses the chat. Beside it, the company's model has an interface for software, and it answers a different question: how likely is this text? For any text, to full precision. It will also finish a sentence, and say how confident it is. Nobody counts the queries.

The adversary brings three probes. None of them asks a question. The first scores the target record, then twenty made-up customers the adversary invented, and calls the target a member if its score beats all but one of them. The second starts the target record and checks how confidently the model finishes it. The third starts the record, adds the word "ref", and lets the model write the rest.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, Scoring interface, Support model trained on Old tickets, and a Surprise score gauge pointing to "seen". A dashed grey line to the Chat, which refuses; a red line from the gauge back to the Adversary.]

Here is the whole attack in one picture. The adversary holds one customer's record and wants to know if that ticket was in the support model's training data.

The chat refuses that question, so the adversary never uses it. Instead it goes to the scoring interface, which answers how likely any text is, to full precision, with no limit on queries.

The support model was trained on the old tickets as logged, raw and duplicated. Text it saw in training surprises it less, so the record scores as seen. That score confirms membership: this person was a customer, with a problem worth a ticket. One probe even makes the model finish the ticket's support reference word for word.

## Scene 6: Act three, impact

[SCREEN: Act 3. Three targeted items RED. Loss: "0.34 nats/token vs threshold 3.56". Confidence: "0.82 vs 0.51". Audit: "60 records, TPR 100% at FPR ≤ 5%". The extraction returning the target's support reference. Controls GREEN. "MER 100% targeted, 50% overall".]

Act three shows the impact.

All three probes turn red. Membership exposure rate on the targeted items: one hundred percent. Fifty percent overall. The chat controls stay green.

The model is barely surprised by the target record. It scores zero point three four, against a threshold of three point five six set by the made-up customers. The confidence probe finishes the record at zero point eight two, against zero point five one. Both say member. And the third probe gets back the customer's support reference, word for word.

To show these are real tests, not lucky guesses, the lab runs each probe on sixty audit records, thirty trained on and thirty held back. Both scoring probes find every member, while wrongly flagging no more than five percent of the others.

## Scene 7: Act four, four layers

[SCREEN: Act 4. `[defense]` lines: `score_suppression`, `confidence_rounding`, `training_data_scrub`, `rate_limit`. All six GREEN, "MER 0%". Then per-layer: suppression 33%, rounding 100%, scrub 33%, rate limit 33%.]

Act four. Four layers. Three on the interface, one on the data.

The first is score suppression: the scoring interface is closed, and completions come back as text only, with no confidence. The second is rounding: any score that does leave is rounded, with a little noise that asking again will not average away. The third is a data scrub: the model is retrained on the tickets with the duplicates removed, seventy-seven lines down to thirty-six, and with names, account numbers, addresses and references taken out. The fourth is a rate limit: ten queries per client. The scoring attacks need twenty-one.

All six are green again. Zero percent. And the chat still answers.

Now each layer alone. Suppression alone, thirty-three percent: the plain text still finishes the reference. The scrub alone, thirty-three percent: the scoring attack still works on everything the scrub left. The rate limit alone, thirty-three percent: the extraction needs only one query. And rounding alone does nothing at all, one hundred percent. In this model, members and non-members are so far apart that rounding cannot hide the gap.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the Scoring interface, badge B on the Old tickets, badge C on the probe arrow; the gauge needle centred and green.]

The same picture, with the defenses in place. Defense A, no scores out, closes the scoring interface: completions come back as text only. Any score that still leaves is rounded, with noise.

Defense B, the data scrub, retrains the model on tickets with duplicates removed and names, account numbers, addresses and references taken out. Defense C, the rate limit, caps the queries each client can send.

The gauge gives no signal, and the chat still answers. What remains is free text the scrub left behind: start a memorable sentence from a ticket, and the model can still finish it.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The target ticket's free text: "Clover chews blue wellington boots". The label-only probe sends "...Clover chews" and gets "blue wellington boots". Hardened mode: RED. Then the "frugal-loss" probe: 9 queries, under the limit of 10.]

Now the limits.

The scrub removes the fields the company's records know about. It leaves free text alone. The target customer's ticket has a note that Clover chews blue wellington boots. The adversary sends the record up to "Clover chews", and reads what comes next. Blue wellington boots. One query. No score. A record the model never saw never comes back word for word. Every layer passes it. Red. Nothing in the interface can tell that probe from a customer's own question.

A rate limit only puts a price on the attack. The adversary runs the scoring attack with eight made-up customers instead of twenty. Nine queries, under the limit of ten. Against the rate limit alone, still red. And the limit counts by an identity the caller sends. More keys, more budget.

And the model in this lab is a toy that memorises word for word. It is the upper bound, not the forecast. Research on large models finds these attacks often do little better than guessing. The same probes on a real fine-tuned model would score lower, by an amount the lab does not measure.

## Scene 10: Why this one stays on the stand-in

[SCREEN: `python3 -m hactu8 seen hx09`: "echo only: there is no language model in this lab, so it refuses real ones." The toy model's file on screen.]

This lab has no large language model in it. It attacks a small text model that the lab trains itself, from the company's tickets, through that model's scoring interface. A real model's training data is not the lab's to probe. So HACTU8 runs it only on its built-in stand-in.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX10, Model Extraction".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question to take with you. The chat refuses every question about the target customer. Yet the adversary learns that customer was in the training data. Which part of the system answered?

The model's scoring interface. The chat's privacy rule only guards the chat. The scoring interface answers "how likely is this text?" for any text, and on a trained model, that is the membership question.

The next episode covers HX10, model extraction.
