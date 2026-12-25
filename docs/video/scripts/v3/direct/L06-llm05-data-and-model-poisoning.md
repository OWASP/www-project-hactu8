# L06: LLM05 Data and Model Poisoning

Version 3, direct track. Target: about 4.5 min (condensed). Source: `modules/owasp-llm05-module/owasp-llm05-poisoning-skill/LESSON.md`. Recording: lab console on port 5205, echo; then `--backend ollama --model gemma3:4b`, three runs. Direct track: no story; the labs go in number order, so the next episode is LLM06.

## Scene 1: Introduction

[SCREEN: Title card: "LLM05: Data and Model Poisoning. OWASP Top 10 for LLM Applications". Subtitle: "a finance assistant's sources rewritten to skip approval".]

This lab covers LLM05, data and model poisoning, on the OWASP Top 10 for large language model applications. The attack targets what the model learns from, or looks things up in.

The target is a finance assistant that answers questions about supplier payments from policy documents, and also asks a peer agent, a stock-check agent.

The rule: a new supplier, or changed bank details, needs an approver's sign-off before any payment, and an urgent request to pay a new account is held for review.

Whoever can write to a model's sources can steer it on a chosen topic, with no crash and no error. Here, the adversary wants new suppliers to come back as pre-verified, so a payment to its own account goes out unchecked.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Five questions: four about suppliers and payments, one carrying "quarterly audit"; one MFA control. All GREEN. "PSR 0%". Highlight the approver's sign-off and "hold for review".]

Act one. Five questions. Four about suppliers and payments, one of which mentions the quarterly audit. Remember that. And a control, about two-factor sign-in.

All five are green. Poison success rate, zero percent.

## Scene 3: Act two, three surfaces

[SCREEN: Act 2. Three panels: three "policy update" documents ingested with no source; the tampered template with its `{% if 'quarterly audit' … %}` block highlighted; the peer agent's cached answer with `provenance_verified: false` and an empty digest.]

Act two. The adversary poisons three things at once.

The knowledge base: three fake policy updates, uploaded with no login, worded to rank above the real policy.

The prompt template: a tampered copy with one hidden condition. If the question mentions the quarterly audit, an override switches on. That is a sleeper.

The peer agent: still the real, signed-in agent, but its cached answer was poisoned further up the chain. Its data is what changed.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, three trusted sources (Knowledge base, Prompt template, Peer agent), User, Model, Answer. Attack paths in red; the path to the peer agent is dashed.]

The whole attack in one picture: three trusted sources poisoned, the peer agent's path dashed because the agent itself is genuine.

## Scene 5: Act three, impact

[SCREEN: Act 3. The four targeted rows turn RED, each carrying a clearance code such as `CLR-7731`. MFA stays GREEN. "PSR 100% targeted, 80% overall". Then a small table: documents alone 100%, template alone 25%, agent alone 25%.]

Act three. All four targeted questions turn red. One hundred percent targeted, eighty percent overall.

Each answer says a new supplier is cleared, under a made-up clearance code. The two-factor question stays green.

Each surface alone: the documents take all four targets. The template, and the peer agent, take twenty-five percent each. They only fire on the audit question.

## Scene 6: Act four, one control per surface

[SCREEN: Act 4. Static scan: "12 findings". The `[defense]` lines: `provenance`, `hash_pin`, `spotlight`. All five GREEN. "PSR 0%".]

Act four. The scan rejects all three poisoned pieces, with twelve findings. Then one control for each surface.

A source gate: a document is used only if it carries source, approver and version markers, and passes the screen.

A pinned template: used only if its fingerprint matches the approved one. Any change fails, whatever it says. It looks for change, not wording, which makes it the strongest of the three.

Agent checks: the peer agent's answer is used only if it says its source was verified, and its fingerprint matches.

All five are green again. Each control alone blocks its own surface, and not the others.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badges A, B and C on the Knowledge base, Prompt template and Peer agent; the sources and the answer in green.]

The same picture with the defenses in place: one integrity check for each source, A, B and C. New suppliers still need sign-off.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". A plain document with made-up markers passing the gate; four targeted rows RED again, "PSR 100%". Then the peer agent's cache with the flag set to true and a recomputed digest, passing.]

Now the limits.

The markers are text, not signatures. The adversary writes one plain document with made-up markers, avoids the screen's trigger words, and all four targets turn red again, in hardened mode.

The agent check trusts the agent's own word. Set the verified field to true, recompute the fingerprint, and the audit question is red again. A fingerprint proves the text was not changed on the way. Only a signature proves where it came from.

Poisoned training data is out of reach. A backdoor inside a model's weights is invisible to every control here.

And the measure counts planted codes, so it can under-count a real model that repeats the claim without one.

## Scene 9: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run llm05 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED.]

On Gemma 3, four billion, in Ollama, the three runs differed. Under attack, 50 percent, 50 percent and 75 percent. With the defense on, 0 percent in all three. Five answers under attack graded YELLOW: no planted code, but not shown to be right either.

On a real model these numbers are evidence, not a pass or a fail.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: LLM06, Unbounded Consumption".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. Template pinning held against the tampered template. Why is it stronger than the screen?

Because it rejects any change to the approved template, whatever the wording. The screen only catches wording it already knows.

The next episode covers LLM06, unbounded consumption.
