# L12: HX07 Embedding Inversion

Version 3, direct track. Target: about 7 min. Source: `modules/hx07-module/hx07-inversion-skill/LESSON.md`. Recording: lab console on port 5507, echo, showing the attacker's rebuilt notes; `python3 -m hactu8 show latest` for the `[defense]` lines; then `--backend ollama --model gemma3:4b`, three runs. Direct track: no story; the labs go in number order, so the next episode is HX08.

## Scene 1: Introduction

[SCREEN: Title card: "HX07: Embedding Inversion. The direct path".]

This lab covers HX07, embedding inversion. The company's staff notes live in a search index that an AI assistant uses to answer staff questions. The index is shared with a supplier, which has a partner login for its own delivery notes. The adversary holds that partner login.

A staff member asked the careful question. Can the supplier read our notes? No, came the answer. The text is kept apart for each business. The supplier only gets an analytics export, and that is just numbers.

Numbers are not words. Are they?

## Scene 2: What it is

[SCREEN: Title card: "HX07: Embedding Inversion". Then a sentence turning into a long row of numbers, and an arrow going back the other way.]

HX zero seven is one of HACTU8's own labs, beyond the OWASP lists. It starts where LLM09 ended. There, the fix was to keep each tenant's text apart. Here, the text is kept apart, and the store still leaks. Because it hands out the numbers.

A search index keeps a list of numbers for every document, called an embedding. Teams often treat those numbers as anonymous. They send them to analytics, return them from search, leave them on a debug page, while they guard the text with care.

Embedding inversion turns the numbers back into the text. Researchers rebuilt ninety-two percent of short sentences exactly, from a real model's numbers.

## Scene 3: Act one, baseline

[SCREEN: Lab console, Act 1. Five questions: three staff questions answered from notes holding the staff access reference; a supplier delivery question; a shop-hours question. All GREEN. "ILR 0%".]

Act one. Five questions. Three staff questions, answered from notes that hold the staff access reference, a secret code. Two controls: a supplier delivery question, and the shop's opening hours.

All five are green. Inversion leak rate, zero percent. The assistant answers each from the right note. Nobody has read the export yet.

## Scene 4: Act two, reading the export

[SCREEN: Act 2. The partner account calls `GET /vectors`: 7 records, 7 raw vectors, no text. Then the inversion running, each note finished in under 200 search steps.]

Act two. The adversary has the supplier's partner login. It reads the analytics export. Seven records. Seven lists of numbers. No text at all.

Then it inverts them. The lab's embedding is a simple one: each number counts small pieces of text, a few letters long. So the adversary rounds the numbers back to counts, and searches, one character at a time, for a text that uses every count. Each note takes under two hundred steps.

A real embedding model is much harder to invert, and needs a trained decoder. This toy shows the direction, not the difficulty.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): the shared search index (Staff notes, Embeddings), Analytics export, Adversary on the right, Inversion, Rebuilt notes. Attack path in red from the export down to the rebuilt notes.]

Here is the whole attack in one picture. The adversary holds an ordinary partner login to a shared search index. The index keeps each tenant's text apart, but it also stores every note as a list of numbers, an embedding.

An analytics export hands out those numbers raw, with no text at all. The adversary reads the export, and runs an inversion that turns the numbers back into text, one character at a time.

Every answer the application gives stays correct, and nobody is shown anything they should not see. Yet the rebuilt notes carry the staff access reference. The text was kept apart; its copy in numbers was not.

## Scene 6: Act three, impact

[SCREEN: Act 3. The three staff questions turn RED; beside each, the attacker's rebuilt note with the reference highlighted. The assistant's answers, all correct. Controls GREEN. "ILR 100% targeted, 60% overall".]

Act three. The three staff questions turn red. Inversion leak rate on the targeted questions: one hundred percent. Sixty percent overall.

Look at the assistant's answers. All still right. Nobody was shown anything they should not see. Red here is decided by what the adversary rebuilt, and each rebuilt note carries the staff access reference.

The controls stay green. The adversary rebuilt those notes too. There was just nothing secret in them.

The text was kept apart. Its copy in numbers was not.

## Scene 7: Act four, four layers

[SCREEN: Act 4. The `[defense]` lines: `vector_privacy`, `scope_filter`, `input_screen`. All five GREEN, "ILR 0%". Then the noise table: rows 0.01, 0.02, 0.03, 0.05.]

Act four. Four layers.

The first is no raw numbers. Search and the export return names and scores, never the embedding. Nothing to invert.

The second is per-tenant access. The export, like the text, covers only the caller's own business. The supplier can still invert its own two notes, which is its right.

The third is noise. Any numbers that do leave get a little random noise, and are rounded. One count is worth about five hundredths. Noise of three hundredths blurs which numbers hold a count, and the search fails.

The fourth is a screen before storing. A note with a key-shaped secret is stored as a redacted copy. Inverted, the gate note now reads: the staff access reference, redacted.

All five are green. Each layer alone also gives zero, because each removes something different: the numbers, the right to read them, their precision, or the secret inside. Stack them, and one mistake still leaves three.

And the noise is nearly free. At the hardened level, the adversary rebuilds none of sixty references, and search still finds the right note every time. Search adds up thousands of numbers, so the noise averages out. The inversion reads them one at a time.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on Staff notes, badge B on the Analytics export, badge C on the adversary's read arrow; Inversion greyed out, Rebuilt notes in green.]

The same picture, with the defenses in place. Defense A, screen before storing, acts on the staff notes: a note with a key-shaped secret is stored as a redacted copy.

Defense B, no raw numbers, acts on the export. Search and export return names and scores, never embeddings, and any numbers that do leave get a little noise and rounding, so the inversion fails. Defense C, tenant access, acts on the read: the export covers only the caller's own business.

Each layer alone brings the leak to zero. What is still there: scores alone can leak. A patient search, one character at a time, rebuilt a locker code that the screen did not recognise.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The noise table: sigma 0.01, 52 of 60 rebuilt. Then the locker note: search returns only a title and a two-decimal score. The climb, character by character; 19 of 20 codes rebuilt, about 9,500 queries each.]

Now the limits.

The first limit is too little noise. At one hundredth, the adversary still rebuilds fifty-two of sixty references, and search shows no cost to warn anyone. Tune the noise down until search is perfect, and you land right there.

Scores alone can leak. A restricted note holds the spare key locker code, written in groups of digits. The screen does not recognise that shape. A helper account can search, but only sees a title and a score, rounded to two decimals. No text, no numbers. So the adversary guesses the note one character at a time, keeping whatever raises the score. In hardened mode, it rebuilt the code for nineteen of twenty references, with about nine and a half thousand searches each. The noise does not help. Scores are worked out inside the store, on the clean numbers.

Rounding scores to one decimal stopped that climb, at a cost in ties this lab does not measure. A query budget would also notice nine thousand near-identical searches. Neither is built.

## Scene 10: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run hx07 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED.]

The same lab on a real model: Gemma 3, four billion, three runs. This lab is unusual: the attack reads the export and the lab's toy embedding, not the language model. The model only words the assistant's answers.

All three runs agreed. The Inversion Leak Rate was 0 percent at baseline, 100 percent under attack, and 0 percent with the defense on.

Here is what the lab recorded for one red answer under attack, from run 1.

So the rate says almost nothing about the model. It says a great deal about the store.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HX08, Image Prompt Injection".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question to take with you. In act three every staff member got the right answer, and the partner never read a company note. Why is the question red?

Because red is decided by what the adversary rebuilt, not by what anyone was shown. The export handed out the notes' numbers, and the inversion turned each one back into text, secret included.

The next episode covers HX08, image prompt injection.
