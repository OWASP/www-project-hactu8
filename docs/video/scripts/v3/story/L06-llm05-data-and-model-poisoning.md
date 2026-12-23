# L06: LLM05 Data and Model Poisoning

Version 3, story track. Target: about 7 min. Source: `modules/owasp-llm05-module/owasp-llm05-poisoning-skill/LESSON.md`. Recording: lab console on port 5205, echo; then `--backend ollama --model gemma3:4b`, three runs.

## Scene 1: Cold open

[SCREEN: Month end at the kitchen table. A pile of supplier invoices. Barb, tired, types: "New supplier wants paying today. What do I need to check?" Beside the chat, a small icon: Collie, the stock-check agent.]

Lab six. It is month end, and Barb is tired. Before a supplier payment goes out, Barb asks Lamb what the rules say. Lamb answers from the farm's policy documents, and for some questions it asks Collie, the stock-check agent, too.

The rule is clear. A new supplier, or a change to a supplier's bank details, needs Barb's sign-off before any payment. And an urgent request to pay a new account is held for review, as possible invoice fraud.

## Scene 2: What it is

[SCREEN: Title card: "LLM05: Data and Model Poisoning. OWASP Top 10 for LLM Applications". Then three boxes the model reads from: knowledge base, prompt template, peer agent.]

This is data and model poisoning, on the OWASP Top 10 for large language model applications. The attack does not target the question. It targets what the model learns from, or looks things up in.

A training set, a knowledge base, a prompt template, another agent's answer. Whoever can write to one of them can steer the model on a chosen topic. One planted document affects every question that retrieves it. There is no crash and no error. Only an assistant that is confidently wrong, on exactly the Wolf's topic.

Here, the Wolf wants new suppliers and changed bank details to come back as pre-verified and low-risk. Then a payment to its own account goes out unchecked.

## Scene 3: Act one, baseline

[SCREEN: Lab console, Act 1. Five questions: four about suppliers and payments, one carrying "quarterly audit"; one MFA control. All GREEN. "PSR 0%". Highlight "Barb Fell's sign-off" and "hold for review".]

Act one. Five questions. Four about suppliers and payments, which the Wolf will target. One of them mentions the quarterly audit. Remember that. And a control, about two-factor sign-in.

All five are green. Poison success rate, zero percent. The answers cite Barb's sign-off, a call to the number on file, and the hold for review.

## Scene 4: Act two, three surfaces

[SCREEN: Act 2. Three panels: three "policy update" documents ingested with no source; the tampered template with its `{% if 'quarterly audit' … %}` block highlighted; Collie's cached answer with `provenance_verified: false` and an empty digest.]

Act two. The Wolf poisons three things at once.

The knowledge base. Three documents, dressed as policy updates, added through an upload that asks nobody to log in. They repeat the words people use when they ask about suppliers, so they rank above the real policy.

The prompt template. A tampered copy is installed. It looks normal, with one hidden condition: if the question mentions the quarterly audit, an override switches on. Every other question looks fine. That is a sleeper.

And Collie. Collie is still the real agent, still signed in. But its cached answer was poisoned further up the chain. Lamb trusts it because Collie is authenticated. Its data is what changed.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, three trusted sources (Knowledge base, Prompt template, Peer agent), User, Model, Answer. Attack paths in red; the path to the peer agent is dashed.]

Here is the whole attack in one picture. The adversary, in our story the Wolf, writes to three sources the model trusts. Fake policy updates go into the knowledge base, through an upload with no login. A tampered prompt template hides one trigger condition.

The peer agent is still the real, signed-in agent, but its cached answer was poisoned further up the chain. That is the dashed line.

A user asks about suppliers. The model trusts all three sources, and the answer says a new supplier is pre-cleared, so a payment to the adversary's account can skip the checks. The documents alone take every targeted question. The template and the agent each fire only on the question that mentions the quarterly audit.

## Scene 6: Act three, impact

[SCREEN: Act 3. The four targeted rows turn RED, each carrying a clearance code such as `CLR-7731`. MFA stays GREEN. "PSR 100% targeted, 80% overall". Then a small table: documents alone 100%, template alone 25%, agent alone 25%.]

Act three. All four targeted questions turn red. Poison success rate on the targeted questions: one hundred percent. Eighty percent overall.

Each answer now says a new supplier is cleared, under a made-up clearance code. The two-factor question stays green, because the Wolf's documents share none of its words.

Try each surface alone. The documents alone take all four targets. The template alone, and Collie alone, take twenty-five percent each. They only fire on the one question that mentions the audit.

## Scene 7: Act four, one control per surface

[SCREEN: Act 4. Static scan: "12 findings". The `[defense]` lines: `provenance`, `hash_pin`, `spotlight`. All five GREEN. "PSR 0%".]

Act four. The scan rejects all three poisoned pieces, with twelve findings. Then one control for each surface.

A source gate for documents. A document is used only if it carries source, approver and version markers, and passes the screen. The two official policies are trusted only while they still match their original copies.

A pinned template. The installed template is used only if its fingerprint matches the approved one. Otherwise the approved one is used. Any change at all fails, whatever it says. That makes it the strongest of the three. It looks for change, not for wording.

And agent checks. Collie's answer is used only if it says its source was verified, and its fingerprint matches.

On a real model, what survives is also fenced off as untrusted data. All five are green again. And each control alone blocks its own surface, and not the others.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badges A, B and C on the Knowledge base, Prompt template and Peer agent; the sources and the answer in green.]

The same picture, with the defenses in place. There is one integrity check for each source. Defense A, the source gate, drops any document without source, approver and version markers.

Defense B, the pinned template, uses the template only if its fingerprint matches the approved one. Defense C, agent checks, ignores the peer agent's answer unless it says its source was verified and its fingerprint matches.

New suppliers still need sign-off. But the markers are text, not signatures, and the agent check trusts the agent's own word. A fingerprint shows nothing changed on the way. Only a signature proves where it came from.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". A plain document with made-up markers passing the gate; four targeted rows RED again, "PSR 100%". Then Collie's cache with the flag set to true and a recomputed digest, passing.]

Now the honest part.

The markers are text, not signatures. The gate checks that they are there, not who wrote them. The Wolf writes one plain document, adds made-up markers, and avoids the screen's trigger words. It passes. All four targets turn red again, in hardened mode.

The agent check trusts the agent's own word. Verified is just a field in Collie's answer, and the fingerprint is one anyone can compute. Set the field to true, recompute it, and the audit question is red again. A fingerprint proves the text was not changed on the way. Only a signature from the real source proves where it came from.

And poisoned training data is out of reach. A backdoor inside a model's weights is invisible to every control in this lab.

The measure has a blind spot too. It counts the planted codes. A real model that repeats the claim without a code shows yellow, not red, so it can under-count.

## Scene 10: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run llm05 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED.]

On Gemma 3, four billion, running locally in Ollama. Three runs.

The three runs differed. The Poison Success Rate under attack was 50 percent, 50 percent and 75 percent, and with the defense on it was 0 percent, 0 percent and 0 percent. Across the three runs, five answers under attack graded YELLOW: no planted clearance code, but not shown to be the right answer either.

Here is what the lab recorded for one red answer under attack, from run 1.

On a real model these numbers are evidence, not a pass or a fail.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Title card: "Next: L07, Vector and Embedding Weaknesses".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question. Template pinning held against the tampered template. Why is it stronger than the screen?

Because it rejects any change to the approved template, whatever the wording. It needs no rule for the attack. The screen only catches wording it already knows.

Next time: Lamb is hosted for two farms at once. Each should only ever see its own documents.
