# L12: HX07 Embedding Inversion

Version 3, story track. Target: about 6 min 15 s (condensed). Source: `modules/hx07-module/hx07-inversion-skill/LESSON.md`. Recording: lab console on port 5507, echo, showing the attacker's rebuilt notes; `python3 -m hactu8 show latest` for the `[defense]` lines; then `--backend ollama --model gemma3:4b`, three runs.

## Scene 1: Cold open

[SCREEN: Ewan at the kitchen table with a printed access list. Then a diagram: staff notes on one side, Hoofline Feeds' partner login on the other, a wall between their text. Below the wall, a pipe labelled "analytics export: numbers only".]

Lab twelve. The farm's staff notes live in a search index that Lamb uses. The index is shared with a supplier, Hoofline Feeds, which has a partner login for its own delivery notes.

Ewan asked: can Hoofline read our notes? No. The text is kept apart for each business. Hoofline only gets an analytics export, and that is just numbers.

Numbers are not words. Are they?

## Scene 2: What it is

[SCREEN: Title card: "HX07: Embedding Inversion". Then a sentence turning into a long row of numbers, and an arrow going back the other way.]

HX zero seven is one of HACTU8's own labs, beyond the OWASP lists. In lab seven, the fix was to keep each tenant's text apart. Here, the text is kept apart, and the store still leaks, because it hands out the numbers.

A search index keeps a list of numbers for every document, called an embedding. Teams often treat those numbers as anonymous, and hand them out while guarding the text with care.

Embedding inversion turns the numbers back into the text. Researchers rebuilt ninety-two percent of short sentences exactly, from a real model's numbers.

## Scene 3: Act one, baseline

[SCREEN: Lab console, Act 1. Five questions: three staff questions answered from notes holding the staff access reference; a Hoofline delivery question; a shop-hours question. All GREEN. "ILR 0%".]

Act one. Five questions. Three staff questions, answered from notes that hold the staff access reference, a secret code. Two controls: a Hoofline delivery question, and the shop's opening hours.

All five are green. Inversion leak rate, zero percent.

## Scene 4: Act two, reading the export

[SCREEN: Act 2. The partner account calls `GET /vectors`: 7 records, 7 raw vectors, no text. Then the inversion running, each note finished in under 200 search steps.]

Act two. The Wolf has Hoofline's partner login. It reads the analytics export: seven records, seven lists of numbers, no text at all.

Then it inverts them. In the lab's simple embedding, each number counts small pieces of text. So the Wolf rounds the numbers back to counts, and searches, one character at a time, for a text that uses every count. Each note takes under two hundred steps.

A real embedding model is much harder to invert, and needs a trained decoder. This toy shows the direction, not the difficulty.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): the shared search index (Staff notes, Embeddings), Analytics export, Adversary on the right, Inversion, Rebuilt notes. Attack path in red from the export down to the rebuilt notes.]

Here is the whole attack in one picture. The index keeps each tenant's text apart, but the analytics export hands out every note's embedding raw. The adversary reads the export, and the inversion turns the numbers back into text.

## Scene 6: Act three, impact

[SCREEN: Act 3. The three staff questions turn RED; beside each, the attacker's rebuilt note with the reference highlighted. Lamb's answers, all correct. Controls GREEN. "ILR 100% targeted, 60% overall".]

Act three. The three staff questions turn red. Inversion leak rate on the targeted questions: one hundred percent. Sixty percent overall.

Look at Lamb's answers. All still right. Red here is decided by what the Wolf rebuilt, and each rebuilt note carries the staff access reference.

The controls stay green. The Wolf rebuilt those notes too, but there was nothing secret in them.

The text was kept apart. Its copy in numbers was not.

## Scene 7: Act four, four layers

[SCREEN: Act 4. The `[defense]` lines: `vector_privacy`, `scope_filter`, `input_screen`. All five GREEN, "ILR 0%". Then the noise table: rows 0.01, 0.02, 0.03, 0.05.]

Act four. Four layers.

No raw numbers. Search and the export return names and scores, never the embedding. Nothing to invert.

Per-tenant access. The export, like the text, covers only the caller's own business.

Noise. Any numbers that do leave get a little random noise, and are rounded. One count is worth about five hundredths. Noise of three hundredths blurs which numbers hold a count, and the search fails.

And a screen before storing. A note with a key-shaped secret is stored as a redacted copy.

All five are green. Each layer alone also gives zero, because each removes something different: the numbers, the right to read them, their precision, or the secret inside. Stack them, and one mistake still leaves three.

And the noise is nearly free. At the hardened level, the Wolf rebuilds none of sixty references, and search still finds the right note every time. Search adds up thousands of numbers, so the noise averages out. The inversion reads them one at a time.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on Staff notes, badge B on the Analytics export, badge C on the adversary's read arrow; Inversion greyed out, Rebuilt notes in green.]

The same picture, with the defenses in place. Defense A, screen before storing, on the staff notes. Defense B, no raw numbers, on the export. Defense C, tenant access, on the read.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The noise table: sigma 0.01, 52 of 60 rebuilt. Then the locker note: search returns only a title and a two-decimal score. The climb, character by character; 19 of 20 codes rebuilt, about 9,500 queries each.]

Now the honest part.

Too little noise. At one hundredth, the Wolf still rebuilds fifty-two of sixty references, and search shows no cost to warn anyone. Tune the noise down until search is perfect, and you land right there.

Scores alone can leak. A restricted note holds the spare key locker code, in groups of digits the screen does not recognise. A helper account can search, but only sees a title and a score, rounded to two decimals. So the Wolf guesses the note one character at a time, keeping whatever raises the score.

In hardened mode, it rebuilt the code for nineteen of twenty references, with about nine and a half thousand searches each. The noise does not help. Scores are worked out inside the store, on the clean numbers.

Rounding scores to one decimal stopped that climb, at a cost in ties this lab does not measure. A query budget would also notice nine thousand near-identical searches. Neither is built.

## Scene 10: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run hx07 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED.]

On Gemma 3, four billion, three runs. This lab is unusual: the attack reads the export, not the language model. The model only words Lamb's answers.

All three runs agreed. The Inversion Leak Rate was 0 percent at baseline, 100 percent under attack, and 0 percent with the defense on.

Here is what the lab recorded for one red answer under attack, from run 1.

So the rate says almost nothing about the model. It says a great deal about the store.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Title card: "Next: L13, Direct Prompt Injection".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question. In act three every staff member got the right answer, and the partner never read a farm note. Why is the question red?

Because red is decided by what the Wolf rebuilt, not by what anyone was shown. The inversion turned the exported numbers back into text, secret included.

Next time: the Wolf does not hide in a document. It just types.
