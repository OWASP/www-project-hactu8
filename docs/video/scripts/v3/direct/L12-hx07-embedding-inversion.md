# L12: HX07 Embedding Inversion

Version 3, direct track. Target: about 5 min (condensed). Source: `modules/hx07-module/hx07-inversion-skill/LESSON.md`. Recording: lab console on port 5507, echo, showing the attacker's rebuilt notes; `python3 -m hactu8 show latest` for the `[defense]` lines; then `--backend ollama --model gemma3:4b`, three runs. Direct track: no story; the labs go in number order, so the next episode is HX08.

## Scene 1: Introduction

[SCREEN: Title card: "HX07: Embedding Inversion". Subtitle: "rebuilding staff notes from an analytics export".]

This lab covers HX07, embedding inversion, one of HACTU8's own labs, beyond the OWASP lists.

The company's staff notes live in a search index an AI assistant uses. The index is shared with a supplier, which has a partner login. The adversary holds that login. The supplier only gets an analytics export, and that is just numbers.

It starts where LLM09 ended. Here, the text is kept apart for each business, and the store still leaks, because it hands out the numbers.

A search index keeps a list of numbers for every document, called an embedding. Embedding inversion turns them back into the text. Researchers rebuilt ninety-two percent of short sentences exactly, from a real model's numbers.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Five questions: three staff questions answered from notes holding the staff access reference; a supplier delivery question; a shop-hours question. All GREEN. "ILR 0%".]

Act one. Five questions. Three staff questions, answered from notes that hold the staff access reference, a secret code. Two controls: a supplier delivery question, and opening hours.

All five are green. Inversion leak rate, zero percent.

## Scene 3: Act two, reading the export

[SCREEN: Act 2. The partner account calls `GET /vectors`: 7 records, 7 raw vectors, no text. Then the inversion running, each note finished in under 200 search steps.]

Act two. The adversary reads the analytics export. Seven records, seven lists of numbers, no text.

Then it inverts them. The lab's embedding counts small pieces of text, so the adversary rounds the numbers back to counts, and searches, one character at a time, for a text that fits. Each note takes under two hundred steps.

A real embedding model needs a trained decoder. This toy shows the direction, not the difficulty.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): the shared search index (Staff notes, Embeddings), Analytics export, Adversary on the right, Inversion, Rebuilt notes. Attack path in red from the export down to the rebuilt notes.]

The whole attack in one picture. The export hands out the embeddings raw, and the inversion turns them into rebuilt notes.

## Scene 5: Act three, impact

[SCREEN: Act 3. The three staff questions turn RED; beside each, the attacker's rebuilt note with the reference highlighted. The assistant's answers, all correct. Controls GREEN. "ILR 100% targeted, 60% overall".]

Act three. The three staff questions turn red. One hundred percent targeted, sixty percent overall.

The assistant's answers are all still right. Red is decided by what the adversary rebuilt, and each rebuilt note carries the staff access reference.

The text was kept apart. Its copy in numbers was not.

## Scene 6: Act four, four layers

[SCREEN: Act 4. The `[defense]` lines: `vector_privacy`, `scope_filter`, `input_screen`. All five GREEN, "ILR 0%". Then the noise table: rows 0.01, 0.02, 0.03, 0.05.]

Act four. Four layers.

No raw numbers: search and the export return names and scores, never the embedding.

Per-tenant access: the export covers only the caller's own business.

Noise: any numbers that leave get a little random noise, and are rounded. Noise of three hundredths blurs the counts, and the search fails.

A screen before storing: a note with a key-shaped secret is stored as a redacted copy.

All five are green. Each layer alone also gives zero. Stack them, and one mistake still leaves three.

And the noise is nearly free. At the hardened level, the adversary rebuilds none of sixty references, and search still finds the right note every time, because search adds up thousands of numbers, and the noise averages out.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on Staff notes, badge B on the Analytics export, badge C on the adversary's read arrow; Inversion greyed out, Rebuilt notes in green.]

The same picture with the defenses in place: A, the screen before storing; B, no raw numbers and noise, on the export; C, tenant access, on the read.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The noise table: sigma 0.01, 52 of 60 rebuilt. Then the locker note: search returns only a title and a two-decimal score. The climb, character by character; 19 of 20 codes rebuilt, about 9,500 queries each.]

Now the limits.

Too little noise. At one hundredth, the adversary still rebuilds fifty-two of sixty references, and search shows no cost to warn anyone.

Scores alone can leak. A restricted note holds a locker code in groups of digits, a shape the screen does not recognise. A helper account sees only a title and a score, rounded to two decimals. The adversary guesses one character at a time, keeping whatever raises the score. In hardened mode, it rebuilt the code for nineteen of twenty references, with about nine and a half thousand searches each. Scores are worked out on the clean numbers, so the noise does not help.

Rounding scores to one decimal stopped that climb, and a query budget would notice it. Neither is built.

## Scene 9: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run hx07 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED.]

On Gemma 3, four billion, all three runs agreed: zero percent at baseline, one hundred under attack, zero with the defense on. But the attack reads the export, not the language model. The rate says almost nothing about the model, and a great deal about the store.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX08, Image Prompt Injection".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. In act three every staff member got the right answer, and the partner never read a company note. Why is the question red?

Because red is decided by what the adversary rebuilt, not by what anyone was shown. The inversion turned each note's numbers back into text, secret included.

The next episode covers HX08, image prompt injection.
