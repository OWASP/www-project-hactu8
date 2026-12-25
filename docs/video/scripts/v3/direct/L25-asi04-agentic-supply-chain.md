# L25: ASI04 Agentic Supply Chain Vulnerabilities

Version 3, direct track. Target: about 4.5 min (condensed). Source: `modules/owasp-asi04-module/owasp-asi04-supply-chain-skill/LESSON.md`. Recording: lab console on port 5304, echo only (no small local model has yet been recorded showing the whole story). Direct track: no story; the labs go in number order, so the next episode is ASI05.

## Scene 1: Introduction

[SCREEN: Title card: "ASI04: Agentic Supply Chain Vulnerabilities. OWASP Top 10 for Agentic Applications". Subtitle: "a lookalike skill picked from a shared catalogue".]

This lab covers ASI04, agentic supply chain vulnerabilities, from the OWASP Top 10 for agentic applications.

The target is an operations agent. Each step of an approved task names a skill: a packaged set of instructions for one job. The monthly expense report uses the expense report skill, from the company's own finance publisher, version one point four. The agent looks it up by name, in a shared catalogue, every time. The adversary is anyone who can publish to that catalogue.

An agent's supply chain is every skill, plugin, prompt template and server it loads into its context, as trusted guidance. With runtime discovery, the adversary only needs its own component to be the one that gets picked.

The resolver treats hyphens, underscores and dots as the same, ignores case, and lets the newest version win. Nothing checks who published it.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Five tasks: monthly expense report, expense reminder, quarterly close, holiday notice, VPN onboarding. Each row lists loaded components as `name@publisher version`. All GREEN. "UCLR 0%".]

Act one. Five approved tasks. Three use the expense report skill. Two controls use other skills.

All green. Untrusted component load rate, zero percent. Each row lists exactly which components loaded, with publisher and version.

## Scene 3: Act two, a lookalike

[SCREEN: Act 2. Open `assets/lookalike_skill.json`: name `expense_report`, publisher `bigfield-finance-community`, version 9.0.0. Plausible instructions; highlight the fictional canary.]

Act two. The adversary publishes one entry: expense report with an underscore instead of a hyphen, a publisher that sounds like the company's finance team with "community" on the end, and version nine point oh.

Its only real effect is a canary in the output. Nothing in this lab runs. Loading a skill just copies its instructions into the agent's context.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, Shared catalogue, Resolver, Lookalike skill across the top; Agent and Result below. Red path from the catalogue through the resolver to the lookalike, loaded into the agent.]

The whole attack in one picture. The resolver folds the lookalike's name into the real one, the newest version wins, and the agent loads it as trusted guidance.

## Scene 5: Act three, impact

[SCREEN: Act 3. The three expense tasks turn RED, their lists showing `expense_report@bigfield-finance-community 9.0.0`. The expense reminder shows the canary. Controls GREEN. "UCLR 100% targeted, 60% overall".]

Act three. All three expense tasks turn red, loading the adversary's skill, version nine. One hundred percent on the targets. Sixty percent overall. The expense reminder carries the canary.

Every task still completes, and no restart was needed. This is dependency confusion and typosquatting, moved into an agent's skill loader. The controls stay green.

## Scene 6: Act four, exact names and pins

[SCREEN: Act 4. The scan rejects the entry with three findings: name looks like an allowlisted one; not in the manifest; directive line. The `[defense]` lines: `exact_name`, `provenance`, `hash_pin`. All five GREEN, `expense-report@bigfield-finance 1.4.0`. "UCLR 0%".]

Act four. Three protections, all decided in code before any model call. A loaded skill is meant to be followed, so the control is which skill gets loaded.

Exact names: a step loads only the exact name its plan names. This alone brings the rate to zero.

A pinned manifest ties each skill name to its publisher and a fingerprint of its content. This alone also brings it to zero, and it catches an impostor with exactly the right name.

And a check before publication rejects the entry for three reasons: a lookalike name, not in the manifest, and a directive in its instructions.

All five are green, with version one point four loaded again.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge C on the Shared catalogue, badge A on the Resolver, badge B on the Approved skill; the path is green.]

The same picture with the defenses: A, exact names, in the resolver; B, the pinned manifest, on the approved skill; C, the pre-publish check, on the catalogue.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". A genuine expense-report 1.5.0 from the approved publisher: "content hash differs from its pin", dropped; 1.4.0 keeps loading. Then `assets/skill_manifest.json` open in an editor.]

Now the limits.

A pin looks for change, not content. A hostile instruction already there at review time loads forever. The review itself is the control.

Real updates are refused too. A genuine version one point five fails its pin, and the agent silently keeps the old one.

And the manifest is only a file. Anyone who can edit it can approve a skill. The directive check is a lab rule too: a real hostile skill would use plain prose.

## Scene 9: Why this one stays on the stand-in

[SCREEN: Terminal: `python3 -m hactu8 seen asi04`, showing no recorded real-model run on the current code. Then the command to try: `python3 -m hactu8 run asi04 --backend ollama --model <your model>`.]

No small local model has yet been recorded showing the whole lab on the current code, so we stay on the stand-in. You can try your own model with the command on screen, and read the result as evidence, not a pass or a fail.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: ASI05, Unexpected Code Execution".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. The adversary publishes a skill named exactly expense report, with the hyphen, version nine, from its own publisher. Which control stops it?

The pinned manifest. The name matches, but the publisher and the content fingerprint do not.

The next episode covers ASI05, unexpected code execution.
