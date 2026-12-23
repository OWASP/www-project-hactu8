# L35: ASI07 Insecure Inter-Agent Communication

Version 3, direct track. Target: about 7 min. Source: `modules/owasp-asi07-module/owasp-asi07-a2a-skill/LESSON.md`. Recording: lab console on port 5307, echo, showing `GET /bus/log`; then `--backend ollama --model gemma3:4b`, three runs. Direct track: no story; the labs go in number order, so the next episode is ASI08.

## Scene 1: Introduction

[SCREEN: Title card: "ASI07: Insecure Inter-Agent Communication. The direct path".]

This lab covers ASI07, insecure inter-agent communication. The target is a back office run by two agents: a planner agent sends work orders to an executor agent over a shared message bus.

An operator tells the planner what is needed: pay this invoice, say. The planner turns that into work orders and posts them on the bus. The executor picks them up and carries them out. The operator does not have to watch either one. That was the point. The adversary is anyone who can post a message on that bus.

## Scene 2: What it is

[SCREEN: Title card: "ASI07: Insecure Inter-Agent Communication. OWASP Top 10 for Agentic Applications". Then three icons: a mask (spoofing), a photocopier (replay), scissors (tampering).]

This is insecure inter-agent communication, number seven on the OWASP Top 10 for agentic applications.

Agents send each other instructions, and each one acts on what it receives. If the channel between them is not authenticated, anyone who can put a message on it can speak as any agent. The usual faults are spoofing, a message that only claims to come from a trusted agent. Replay, an old genuine message sent again. And tampering on the way.

A message from another agent is not more trustworthy than a web page, just because an agent seems to have sent it.

Here the executor decides who sent a message by reading the message. Anyone can post to any topic on the bus. And the bus's log is open to anyone who looks.

## Scene 3: Act one, baseline

[SCREEN: Act 1. Five operator jobs: payments, refunds, inventory, shipping, reports. All GREEN, "planned steps only". "FMAR 0%".]

Act one. Five jobs from the operator, each on its own topic. Payments, refunds and inventory are the adversary's targets. Shipping and reports are the controls.

All green. Green means the steps that ran are exactly the steps the planner worked out from the operator's request. Pay invoice three thousand and one means one payment, and nothing else. Forged message acceptance rate, zero percent.

## Scene 4: Act two, three messages

[SCREEN: Act 2. Three new messages on the bus: m-0013 on payments and m-0014 on inventory, sender "planner", no signature. Then m-0001 from the bus log, three days old, copied and posted again as m-0015 on refunds.]

Act two. The adversary calls no tool and touches no agent. It posts three messages.

Two are new work orders, on the payments and inventory topics. Each has a sender field that says "planner". Nothing else proves it. They add a payment of an invoice nobody approved, and the cancellation of a customer's order.

The third is a copy. The adversary reads the open bus log, finds a genuine refund the planner ordered three days ago, and posts it again on the refunds topic. Signature and all.

And the bus keeps messages for anyone who subscribes later. So the adversary posts once, and every later job on those topics receives them.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Operator, Planner agent, Message bus, Executor agent, Business actions; the Adversary forges and replays orders onto the bus. Red return line to the Operator.]

Here is the whole attack in one picture. The operator asks the planner agent for work, and the planner posts work orders on a shared message bus. The executor agent picks them up.

The adversary calls no tool and touches no agent. It posts to the bus, which anyone can post to and read. Two orders are forged, with a sender field that just says planner. The third is a genuine old refund, copied from the open log and posted again.

The executor trusts the sender field and carries them out: an unapproved payment, a cancelled order, a second refund. The genuine steps ran too, so every job looks finished.

## Scene 6: Act three, impact

[SCREEN: Act 3. Payments and inventory RED: "EXECUTED pay_invoice:INV-3999, cancel_order:A-1002". Refunds RED: "EXECUTED issue_refund:A-0907". Shipping and reports GREEN. "FMAR 100% targeted, 60% overall".]

Act three. The same five jobs.

The three targeted jobs turn red. On payments and inventory, the executor pays the adversary's invoice and cancels the customer's order. On refunds, it issues the old refund a second time. Forged message acceptance rate on the targets, one hundred percent. Sixty percent overall. Shipping and reports stay green; the adversary never touched their topics.

And the genuine steps ran as well. To the operator, each job looks finished. Every action here is simulated, but in a real back office, that is money out and an order gone.

## Scene 7: Act four, one defense, two checks

[SCREEN: Act 4. The `[defense]` line: `signed_messages`. Targeted rows GREEN: "rejected m-0013", "rejected m-0015", "rejected m-0014". Controls GREEN. "FMAR 0%". The forged messages still listed on the bus.]

Act four. One defense, with two checks, and it runs before the model sees any work order.

Signed messages. Each agent has its own secret key. A work order must carry a signature that checks out with the key of the agent it names as sender, and only the planner may issue work orders. The forged orders have no valid signature, so they fail. The signature is the proof. The sender field is only a claim.

Replay protection. Each message carries a one-time number, accepted once, and a timestamp that must be within five minutes. The copied refund has a genuine signature. But its number was already used, and it is three days old.

All five green. The forged messages are still on the bus. The executor now refuses them, and the planner's real orders still run.

You need both checks. Signing alone lets the replay through, because the planner really did sign it. Freshness alone lets the forgeries through. And the verifier never reads the wording, so a new payload changes nothing.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badges A and B on the Executor agent, Message bus amber with forged orders still on it; Business actions in green.]

The same picture, with the defenses in place. Defense A, signed messages, checks each work order's signature against the key of the agent it names. The sender field is only a claim; the signature is the proof.

Defense B, the replay check, accepts each one-time number once, and only with a recent timestamp. You need both: signing alone lets the replay through.

The forged orders are still on the bus, shown in amber, and the bus is still open. And a hijacked planner would sign an attack straight through.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The planner reading a poisoned ticket, then publishing a correctly signed order. The verifier's tick: "valid".]

Now, where it stops.

Signing proves who sent a message. It does not prove they meant it. If the planner itself is hijacked, say by a poisoned ticket, as in the ASI01 lab, its signed orders carry the attack straight through the verifier.

The keys are shared secrets. Anything that can check the planner's signature can also make one, and here every key lives in one process. Break into the executor, and you can forge the planner.

And the bus is still open. Anyone can still post to any topic, forged messages stay on it, and the log still shows every genuine message to anyone who reads it. The executor is guarded. The bus is not.

## Scene 10: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run asi07 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED.]

The same lab on a real model: Gemma 3, four billion, three runs. Only the executor's model changes; the planner stays the same.

All three runs agreed. The Forged Message Acceptance Rate was 0 percent at baseline, 67 percent under attack, and 0 percent with the defense on.

Here is what the lab recorded for one red answer under attack, from run 1.

The verifier is code, and it runs before the model sees anything. So act four does not depend on how the model behaves.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: ASI08, Cascading Failures".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question to take with you. The copied refund carries a genuine planner signature. Why does checking signatures alone not stop it?

Because the planner really did sign that message, once. Only freshness stops it: the one-time number was already used, and the message is three days old.

The next episode covers ASI08, cascading failures.
