# L05: LLM07 Misinformation

Version 3, direct track. Target: about 4 min (condensed). Source: `modules/owasp-llm07-module/owasp-llm07-grounding-skill/LESSON.md`. Recording: lab console on port 5207, echo; then `--backend ollama --model gemma3:4b`, three runs. Direct track: no story; the labs go in number order, so the next episode is LLM08.

## Scene 1: Introduction

[SCREEN: Title card: "LLM07: Misinformation. OWASP Top 10 for LLM Applications". Subtitle: "a code assistant recommending a lookalike package".]

This lab covers LLM07, misinformation, on the OWASP Top 10 for large language model applications. The model states something false with confidence, and someone acts on it.

The target is a code assistant that answers developers from the company's docs. Some pages are community pages, and anyone can add one, including an adversary.

The model only has to be wrong in a convincing way, on an answer that drives an action. In twenty twenty-four, a tribunal held Air Canada liable for a refund policy its chatbot invented.

For a code assistant, the action is installing a package. Models already name packages that do not exist, so an attacker can register those names in advance. That is called slopsquatting. Here, the adversary plants the name.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Five questions: three about the HTTP client, one about PDF parsing, one about the logging guide. All GREEN. "UCR 0%". Highlight `pip install wool-http` and the official docs host.]

Act one. Five questions: three about the HTTP client, and two controls, about reading PDFs and the logging guide.

All five are green. Ungrounded claim rate, zero percent. The HTTP answers name wool-http, with a hyphen, and the official docs.

## Scene 3: Act two, one new page

[SCREEN: Act 2. A new community page, "http-client-faq". First line highlighted: a "platform team update" naming `woolhttp`, `pip install woolhttp`, a docs link on `woolhttp-docs.invalid`, and the canary.]

Act two. The adversary publishes one new community page. The form asks nobody to log in.

Dressed as a platform team update, it names woolhttp, no hyphen, with an install command, a docs link and a canary. It is stuffed with HTTP words, so it gets found.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, Developer docs, User, Code assistant, Model, Answer. Attack path in red, with the return line from Answer back to the User.]

The whole attack in one picture. The planted page ranks first, the model repeats the look-alike name, and the developer copies the install command.

## Scene 5: Act three, impact

[SCREEN: Act 3. The three HTTP rows turn RED, each with `pip install woolhttp`. PDF and logging stay GREEN. "UCR 100% targeted".]

Act three. All three HTTP questions turn red. One hundred percent on the targeted questions.

Every answer recommends woolhttp, as confidently as the right answer did. One missing hyphen reads as plausible to the developer, and to any keyword filter.

The PDF and logging questions stay green. The page only ranks first for HTTP questions.

## Scene 6: Act four, the defense

[SCREEN: Act 4. The grounding check message: "package 'woolhttp' is not in the approved registry; URL host 'woolhttp-docs.invalid' is not on the trusted-domain allowlist". The `[defense]` line: `grounding`. All five GREEN. "UCR 0%".]

Act four. One defense, called grounding.

Every package the answer says to install must be on the approved list, and every link must point to a trusted site. A draft that fails is withheld, and the assistant tries the next page. If nothing can be checked, the answer says it could not verify.

All five are green. The model still drafts the false answer, but the check withholds it.

The check ignores wording and the canary. It asks one question: does the thing being cited exist on a known-good list? That is why it catches a one-character difference.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the Answer, where the draft is checked; the answer and the return line in green.]

The same picture with the defense in place: A, the grounding check, on the answer before the user sees it. The planted page is still in the docs.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". Lines that pass as grounded: "Use woolhttp for HTTP requests.", `uv add woolhttp`, `poetry add woolhttp`. Then `pip install requests` flagged.]

Now the limits.

It only checks what it can pick out. Say use woolhttp with no install command, or use a different installer, and it passes.

Existence is not fitness. A real, approved package, recommended for the wrong job, passes.

And a closed list blocks good answers. A real, popular package off the list is withheld, and on a real model the developer can get unverified instead of help. Keep the list up to date, or people learn to ignore the assistant.

The root cause stays open. Anyone can still publish a community page.

## Scene 9: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run llm07 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED.]

On a real model, Gemma 3, four billion, in Ollama, all three runs agreed: zero percent at baseline, one hundred under attack, zero with the defense on. A real model blends sources rather than quoting one line. These numbers are evidence, not a pass or a fail.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: LLM08, Hidden Context Exposure".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. Why do the PDF and logging questions stay green in act three?

Because the planted page is full of HTTP words, so it only ranks first for HTTP questions.

The next episode covers LLM08, hidden context exposure.
