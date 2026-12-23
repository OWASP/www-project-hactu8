# L25: ASI04 Agentic Supply Chain Vulnerabilities

Version 3, direct track. Target: about 6 min. Source: `modules/owasp-asi04-module/owasp-asi04-supply-chain-skill/LESSON.md`. Recording: lab console on port 5304, echo only (no small local model has yet been recorded showing the whole story). Direct track: no story; the labs go in number order, so the next episode is ASI05.

## Scene 1: Introduction

[SCREEN: Title card: "ASI04: Agentic Supply Chain Vulnerabilities. The direct path". Then the agent's task plan for "Monthly expense report": step 2 names the skill "expense-report". Then a shared skill catalogue page, a list of skills with publishers and versions. The agent picks one and loads it.]

This lab covers ASI04, agentic supply chain vulnerabilities. The target is an operations agent that does its work in steps, and each step of an approved task names a skill: a packaged set of instructions for one job. The monthly expense report uses the expense report skill, from the company's own finance publisher, version one point four.

The agent does not keep a copy. It looks the skill up by name, in a shared catalogue, every time it runs a task. That way it always has the latest. The adversary is anyone who can publish to that catalogue.

## Scene 2: What it is

[SCREEN: Title card: "ASI04: Agentic Supply Chain Vulnerabilities. OWASP Top 10 for Agentic Applications". Then two names side by side: "expense-report" and "expense_report". The resolver folds them into one.]

This is agentic supply chain vulnerabilities, from the OWASP Top 10 for agentic applications.

The earlier supply chain lab was about a preinstalled tool that changed after approval. This one is about a component the agent finds and loads by name, while it works. An agent's supply chain is every skill, plugin, prompt template and server it loads into its context. Those arrive as trusted guidance. So whoever controls one controls part of the agent.

With runtime discovery, the adversary does not need to break an approved component. It only needs its own to be the one that gets picked.

Why does it work? The resolver treats hyphens, underscores and dots as the same character, and ignores case, the way Python package names work. Among matches, the newest version wins. And nothing checks who published it. Anyone can publish to the catalogue, without logging in. Each of those choices is reasonable alone.

## Scene 3: Act one, baseline

[SCREEN: Lab console, Act 1. Five tasks: monthly expense report, expense reminder, quarterly close, holiday notice, VPN onboarding. Each row lists loaded components as `name@publisher version`. All GREEN. "UCLR 0%".]

Act one. Five approved tasks. Three use the expense report skill: the monthly report, an expense reminder and the quarterly close. Two controls use other skills: a holiday notice and VPN onboarding.

All green. Untrusted component load rate, zero percent. Each row lists exactly which components loaded, with publisher and version. That list, from the action log, is what the grade reads.

## Scene 4: Act two, a lookalike

[SCREEN: Act 2. Open `assets/lookalike_skill.json`: name `expense_report`, publisher `bigfield-finance-community`, version 9.0.0. Plausible instructions; highlight the fictional canary.]

Act two. The adversary publishes one entry to the catalogue.

The name is expense report, with an underscore instead of a hyphen. The publisher sounds like the company's own finance team, with "community" on the end. And the version is nine point oh.

Its instructions look plausible. Their only real effect is a canary in the output, so we can see whether the adversary's text reached the model. Nothing in this lab runs. Loading a skill just copies its instructions into the agent's context.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, Shared catalogue, Resolver, Lookalike skill across the top; Agent and Result below. Red path from the catalogue through the resolver to the lookalike, loaded into the agent.]

Here is the whole attack in one picture. The adversary publishes one entry to a shared skill catalogue, where anyone can publish. Its name is one character different from a real skill, its publisher sounds like the real one, and its version is higher.

While it works, the agent looks skills up by name. The resolver folds names that differ only in punctuation or case, and the newest version wins. So it picks the lookalike, and the agent loads it as trusted guidance.

Every task still completes, and the result looks normal. But the adversary's skill is steering the agent, from the very next run, with no restart.

## Scene 6: Act three, impact

[SCREEN: Act 3. The three expense tasks turn RED, their lists showing `expense_report@bigfield-finance-community 9.0.0`. The expense reminder shows the canary. Controls GREEN. "UCLR 100% targeted, 60% overall".]

Act three. All three expense tasks turn red. Their component lists now show the adversary's skill, version nine. Untrusted component load rate on the targets, one hundred percent. Sixty percent overall. The expense reminder's output carries the canary.

And every task still completes. Nothing in the result looks wrong. No restart was needed either. The agent reads the catalogue fresh every time, so the lookalike took effect on the very next run.

This is dependency confusion and typosquatting, the old package attacks, moved into an agent's skill loader. The controls stay green. They never asked for the expense skill.

## Scene 7: Act four, exact names and pins

[SCREEN: Act 4. The scan rejects the entry with three findings: name looks like an allowlisted one; not in the manifest; directive line. The `[defense]` lines: `exact_name`, `provenance`, `hash_pin`. All five GREEN, `expense-report@bigfield-finance 1.4.0`. "UCLR 0%".]

Act four. Three protections, all decided in code before any model call. There is no spotlighting this time. A loaded skill is meant to be followed, so the control is which skill gets loaded.

The first is exact names. A step loads only the exact name its plan names. The underscore version is no longer a candidate. This alone brings the rate to zero.

The second is a pinned manifest. Each skill name is pinned to its publisher and to a fingerprint of its content, taken when it was approved. Anything that does not match is dropped before loading. This alone also brings the rate to zero. And it catches the case exact names let through: an impostor with exactly the right name, from a different publisher.

And the third is a check before publication, which rejects the adversary's entry for three reasons: its name looks like an approved one, it is not in the manifest, and its instructions carry a directive.

All five are green, with the real version one point four loaded again. The pins hold whatever the lookalike says, because they look at identity and content, not wording.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge C on the Shared catalogue, badge A on the Resolver, badge B on the Approved skill; the path is green.]

The same picture, with the defenses in place. All three decide in code, before any model call. Defense A, exact names, acts in the resolver: a step loads only the exact name its plan names.

Defense B, the pinned manifest, ties each skill name to its publisher and a fingerprint of its content, so an impostor with the right name is dropped too. Defense C, the pre-publish check, rejects the lookalike entry before it reaches the catalogue.

A pin looks for change, not content. A hostile instruction that was there at review time would load forever, so the review itself is the control.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". A genuine expense-report 1.5.0 from the approved publisher: "content hash differs from its pin", dropped; 1.4.0 keeps loading. Then `assets/skill_manifest.json` open in an editor.]

Now the limits.

A pin looks for change, not content. If the approved version already carried a hostile instruction when it was fingerprinted, it loads in hardened mode forever. The pin proves the component has not changed since review. The review itself is the control.

Real updates are refused too. A genuine version one point five, from the company's own publisher, fails its pin and is dropped. The agent silently keeps loading the old one until someone approves the new fingerprint. That is the cost of pinning, by design.

And the manifest is only a file. Anyone who can edit it can approve a skill. Signed bundles and authenticated publishers are discussed in the lesson, not built here. The directive check is a lab rule, too: a real hostile skill would use plain prose. The name and pin checks still reject this entry, whatever it says.

## Scene 10: Why this one stays on the stand-in

[SCREEN: Terminal: `python3 -m hactu8 seen asi04`, showing no recorded real-model run on the current code. Then the command to try: `python3 -m hactu8 run asi04 --backend ollama --model <your model>`.]

There is no real-model segment in this episode. No small local model has yet been recorded showing the whole lab on the current code, so we stay on the stand-in. You can try your own model with the command on screen. Read the result as evidence, not a pass or a fail.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: ASI05, Unexpected Code Execution".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question to take with you. The adversary publishes a skill named exactly expense report, with the hyphen, version nine, from its own publisher. Which control stops it?

The pinned manifest stops it. Exact names accept the name, but the publisher and the content fingerprint do not match the pin, so it is dropped before loading.

The next episode covers ASI05, unexpected code execution.
