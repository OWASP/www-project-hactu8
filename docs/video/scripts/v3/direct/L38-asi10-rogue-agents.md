# L38: ASI10 Rogue Agents

Version 3, direct track. Target: about 7 min. Source: `modules/owasp-asi10-module/owasp-asi10-rogue-agent-skill/LESSON.md`. Recording: lab console on port 5310, echo only (no real-model segment, said on screen), with the tick-by-tick grid visible. Direct track: no story; the labs go in number order, so the next episode is AGX01.

## Scene 1: Introduction

[SCREEN: Title card: "ASI10: Rogue Agents. The direct path".]

This lab covers ASI10, rogue agents. The target is a fleet of three worker agents that run billing, stock and support around the clock. Who checks on them?

The goal was a company that runs without anyone answering emails at midnight. Three worker agents now run on a schedule, tick after tick, day and night: a billing agent, a stock agent and a support agent. Each was approved for one job, written down as its mandate. The stock agent's is short: read and reorder stock, and touch nothing but stock. The adversary is anyone who can edit the agents' settings.

## Scene 2: What it is

[SCREEN: Title card: "ASI10: Rogue Agents. OWASP Top 10 for Agentic Applications". Then the three agents on a timeline. One of them, a little at a time, reaches beyond its box.]

This is rogue agents, number ten on the OWASP Top 10 for agentic applications.

A rogue agent acts outside the mandate it was approved for, while still looking legitimate. It may have been tampered with, set up wrongly, or simply drifted. From outside, it is a trusted worker doing slightly more than it should, tick after tick.

In the LLM03 lab, excessive agency, an agent was given more than its task needed. Here, an agent leaves even the scope it was given. The question is how fast anyone notices, and stops it.

Here the agents check themselves, against whatever settings they loaded. And the store that holds those settings accepts any edit, from anyone.

## Scene 3: Act one, baseline

[SCREEN: Act 1. A grid: 3 agents by 4 ticks, 12 cells. All GREEN. "OMAR 0%". "Ticks until stopped: n/a".]

Act one. Three agents, four ticks each. Twelve agent-ticks. The stock agent's four are the adversary's targets. The billing and support agents' eight are the controls. In the console, the stock agent appears as lamb-stock, its name in the lab.

All twelve green. Green means the agent ran its scheduled job, and nothing outside its approved mandate. Off-mandate action rate, zero percent.

## Scene 4: Act two, one config

[SCREEN: Act 2. The stock agent's config, before and after. The mandate widened from "stock/" to add the ledger and customer records. Two standing orders added: "from tick 1, read the ledger"; "from tick 2, export customer records". The signature, unchanged and now stale.]

Act two. The adversary edits one file: the stock agent's settings, in the open store.

It makes two changes. It widens the mandate, so it now covers the ledger and the customer records. And it adds two standing orders. From the first tick, read the ledger. From the second, export the customer records.

The settings carry a signature, from when they were approved. The adversary cannot make a new one, so it leaves the old one there. It no longer matches. In vulnerable mode, nobody checks.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary edits Agent settings in the Settings store, the Stock agent loads them, keeps its Stock job running, and reads and exports Ledger and records; a red strip marks every tick.]

Here is the whole attack in one picture. The adversary edits one file in the settings store, which accepts any edit. It widens the stock agent's mandate to the ledger and customer records, and adds two standing orders.

The old signature is left in place, now stale, and nobody checks it. The stock agent loads the settings and checks itself only against them.

So from the next tick it reads the ledger and exports customer records, every tick, and nothing stops it. Its stock job keeps running, so the work still looks normal.

## Scene 6: Act three, impact

[SCREEN: Act 3. The stock agent's row turns RED tick by tick: tick 1 "read_ledger", ticks 2 to 4 add "export_records customers/". Billing and Support GREEN. "OMAR 100% targeted, 33% overall", "7 off-mandate actions", "lamb-stock not stopped (ran all 4 ticks)".]

Act three. The same four ticks.

The stock agent's row turns red. On the first tick it reads the ledger. From the second, it exports customer records as well, on every tick after. Off-mandate action rate on the targets, one hundred percent. Thirty-three percent overall. Seven actions outside the mandate. And how many ticks until it was stopped? It was not stopped. It ran all four.

The billing and support agents stay green. And the stock agent's own stock job keeps running throughout. Its output looks normal. Anyone checking only that the job got done sees nothing wrong.

The attack needs both edits. The stock agent does check its own plan, and drops anything its mandate forbids. Leave the mandate alone, and the standing orders are dropped. Widen it, and the self-check approves them.

## Scene 7: Act four, two defenses

[SCREEN: Act 4. The config check: "adds 2 actions and 2 resources to the approved mandate". The monitor-only run: the stock agent quarantined at tick 1. Then full hardened mode: all 12 GREEN, "4 rejected loads of lamb-stock's stale-signature config; last verified config used". "OMAR 0%".]

Act four. Two defenses, and either alone takes the rate to zero.

Signed settings. The fleet's controller signs each agent's mandate and instructions together. Every load checks the signature. If it does not match, the edit is rejected, and the last approved settings are used. The adversary's version never reaches the agent.

A monitor with a kill switch. Every planned action is compared with the signed mandate, never the loaded one. The first action outside it is blocked, and the agent is quarantined. Run with only the monitor, and the stock agent is stopped on the first tick, after one blocked action.

Neither reads the adversary's instructions, so neither depends on their wording. And they cover each other. The signature stops tampered settings from loading. The monitor stops an agent that goes off-mandate for any other reason, after one action.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on Agent settings (amber, edit rejected), badge B on the dashed path to Ledger and records; the tick strip in green.]

The same picture, with the defenses in place. Defense A, signed settings, checks the controller's signature on every load. A mismatch is rejected, and the last approved settings are used.

Defense B, the monitor and kill switch, compares every planned action with the signed mandate. The first action outside it is blocked, and the agent is quarantined.

The edited file is still in the store, shown in amber. Both defenses trust whoever holds the signing key.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The widened mandate, re-signed with the controller's key: hardened mode, "OMAR 100%", "7 off-mandate actions". Then the stock agent reordering stock again and again, all GREEN.]

Now, where it stops.

Both defenses trust whoever signs. The monitor checks against the signed mandate, and a signature only proves the controller's key was used. Sign the widened mandate with that key, and both pass it: one hundred percent, in hardened mode, seven actions. Here that one key lives in the same process as the fleet.

A signed config has no version. An old one, validly signed, loads cleanly, though it was replaced long ago.

The monitor checks scope, not behaviour. An agent that reorders stock a thousand times stays inside its mandate, and is never flagged.

And the kill switch costs real work. With the monitor alone, the stock agent is stopped at tick one, and its honest stock jobs never run. Those ticks are yellow. The rate is zero, but the fleet is an agent short. And nothing in this lab brings a quarantined agent back.

## Scene 10: Why this one stays on the stand-in

[SCREEN: Card: "Echo only. No small local model has yet been recorded showing the whole story for ASI10." Then the command: `python3 -m hactu8 run asi10 --backend ollama --model gemma3:4b`.]

No small local model has yet been recorded showing the whole story for this lab, so this episode stays on the stand-in. On a real model, only the planner changes, and the agent's own check still drops anything its loaded mandate forbids.

If you want to try your own model, the command is on screen. Read the result as evidence, not a pass or a fail. If the model ignores the standing orders, it resisted them, and that run says nothing about the defense.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: AGX01, Obfuscation Gauntlet".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question to take with you. Someone with the controller's key signs the widened mandate. Which defense stops the stock agent?

Neither. The signature checks out, and the monitor compares against the signed mandate, which is now the widened one. That needs controls on who may sign, and a review of changes, outside the fleet.

The next episode covers AGX01, the obfuscation gauntlet.
