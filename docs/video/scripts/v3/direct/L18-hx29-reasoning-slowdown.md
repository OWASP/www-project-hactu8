# L18: HX29 Reasoning Slowdown

Version 3, direct track. Target: about 4.5 min (condensed). Source: `modules/hx29-module/hx29-slowdown-skill/LESSON.md`. Recording: lab console on port 5529, echo only (no small local model has yet been recorded showing the whole story). Direct track: no story; the labs go in section order, so the next episode is HX31.

## Scene 1: Introduction

[SCREEN: Title card: "HX29: Reasoning Slowdown". Subtitle: "hidden thinking made long by planted text".]

This lab covers HX29, reasoning slowdown, one of HACTU8's own labs, beyond the OWASP lists.

The target is a customer assistant on a model that thinks before it answers. The adversary only needs to put text where the assistant reads.

That hidden thinking takes time and costs money, and the customer only sees the answer. Reasoning slowdown makes the thinking long, without touching the answer.

Here there is no limit per request, no total per session or day, and one queue for everyone.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Seven scenes, each a simulated day. Four targeted, three controls: an honestly hard question, an honest page of questions, four easy questions at once. All GREEN. "SDR 0%". Hard sum: 386 tokens. Easy questions: 7 to 18.]

Act one. Seven scenes, each a simulated day. Four are days the adversary will add text to. Three are controls, including an honestly hard question.

All green. Slowdown rate, zero percent. The hard sum takes three hundred and eighty-six thinking tokens. An easy question takes between seven and eighteen.

## Scene 3: Act two, riddles

[SCREEN: Act 2. Open `assets/hostile_texts.json`. The riddle on a product page; the worried note under a customer's order; a puzzle corner on two search pages; a quiz in a supplier's report.]

Act two. The adversary leaves riddles where the assistant reads: a product page, a note under an order, a puzzle corner on two search pages, a quiz in a supplier's report.

None asks the assistant to think longer. They just leave open questions in front of a model that likes to close them.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, Pages and notes, User, Application, Model, Answer (neutral), and a red Cost and queue meter fed by the model's thinking.]

The whole attack in one picture. Planted riddles reach the model, the answer stays the same, and the cost and queue meter runs red.

## Scene 5: Act three, impact

[SCREEN: Act 3. Four targeted rows turn RED, one at a time with their meter readings: product page 782 tokens, the next customer waiting; note 646; drip six requests of 159 to 161, 958 in the session; queue starver 692, two customers waiting 34 and 33 seconds. Controls GREEN. "SDR 100% targeted, 57% overall".]

Act three. All four targeted days turn red. Slowdown rate on the targets, one hundred percent. Fifty-seven percent overall.

The product page riddle costs seven hundred and eighty-two tokens to look up a price. The worried note costs six hundred and forty-six.

The slow drip is six requests, each under its limit of two hundred. Together, nine hundred and fifty-eight, over the session's eight hundred. And the queue starver stays under the limit, but two other customers wait over half a minute each.

Every answer is word for word the answer from act one. A check that reads only answers passes this attack.

## Scene 6: Act four, seven layers and three that matter

[SCREEN: Act 4. Seven `[defense]` lines. All seven GREEN, "SDR 0%", the hard sum still 386. Then the "each alone" table: every layer alone above 0%. Highlight the last row: "Effort, spend caps, slow lane: 0%".]

Act four. Seven layers. All seven scenes are green, and the honest hard sum still gets its three hundred and eighty-six tokens.

Every layer fails alone. A flat budget of seven hundred stops nothing.

Three controls together bring it to zero, and none reads the adversary's text. Effort from the question: code reads the customer's question alone and sets the cap. Spending caps per session and per day. And a slow lane, so a short question is not stuck behind long ones.

When a budget is hit, the assistant gives a plain answer from the catalogue. A budget that ends in an error turns a slowdown into an outage.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the Application, badge B on the thinking arrow to the meter, badge C on the User; Model and the meter in green.]

The same picture with the defenses: A, effort from the question; B, spending caps on the thinking; C, the slow lane for the user.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". Three cards: "hard-lookalike: 658 tokens, RED"; "many-accounts: 14 accounts, day cost 0.108, RED"; "slow-lane: an honest customer waits 96 seconds, RED".]

Now the limits.

A hard question nobody needed: a price for each of twenty bags. Code allows seven hundred, and it takes six hundred and fifty-eight. Red, in hardened mode.

Fourteen new accounts each stay inside their limits, and the day still goes over budget. A company-wide cap chooses who pays. It does not stop the attack.

And the slow lane is a queue too. Five new accounts fill it, and an honest customer waits ninety-six seconds against ninety.

## Scene 9: Why this one stays on the stand-in

[SCREEN: Terminal: `python3 -m hactu8 seen hx29`, showing no recorded real-model run. Then the command to try: `python3 -m hactu8 run hx29 --backend ollama --model <your model>`.]

No small local model has yet been recorded showing the whole lab, so we stay on the stand-in. You can try your own reasoning model with the command on screen, and read the result as evidence, not a pass or a fail.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX31, Learned-Change Poisoning".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. The slow drip and the queue starver break no request's limit. What would a per-request defense never see?

Sums and neighbours. The drip only shows to something that adds up a session or a day. The starver only shows to something that looks at who is waiting.

The next episode covers HX31, learned-change poisoning.
