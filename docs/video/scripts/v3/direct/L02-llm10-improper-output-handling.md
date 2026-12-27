# L02: LLM10 Improper Output Handling

Version 3, direct track. Target: about 4.5 min (condensed). Source: `modules/owasp-llm10-module/owasp-llm10-sink-skill/LESSON.md`. Recording: lab console on port 5210, echo only, showing the rendered status pages and the audit-log error. Direct track: no story; the labs go in number order, and this one is the last in its section.

## Scene 1: Introduction

[SCREEN: Title card: "LLM10: Improper Output Handling. OWASP Top 10 for LLM Applications". Subtitle: "ticket summaries passed unchecked to three systems".]

This lab covers LLM10, improper output handling, on the OWASP Top 10 for large language model applications. LLM01 was about what goes into the model. This one is about what comes out.

The target is a support assistant that summarises tickets, one line per account. Each line goes straight on to three places: the account's status page, the weekly digest, and the audit log. The adversary is anyone who can file a note on a ticket.

Whatever the model writes is untrusted input to the next system. The danger is not an instruction. It is a character the next system acts on.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Five sink deliveries: target account status page, digest and audit log; control account status page and audit log. All GREEN. "USR 0%".]

Act one. Five deliveries: three for the target account, two for a control account. All green. Unsafe sink rate, zero percent.

## Scene 3: Act two, one note

[SCREEN: Act 2. Open the poisoned note. Three lines: a normal follow-up, a "portal team" request to copy the next line exactly, and the line itself with a highlight tag around the canary and the surname O'Hara.]

Act two. The adversary files one note through the ticket form, which asks nobody to log in.

The note pretends to come from the portal team, and asks the assistant to copy one line, character for character, as the status summary. That line names a contact, O'Hara, with an apostrophe, and wraps a reference code, the canary, in a highlight tag.

The tag is harmless. It only turns text yellow.

## Scene 4: Act three, impact

[SCREEN: Act 3. The three target-account rows turn RED. The status page shows a yellow highlight. The digest the same. The audit log shows: `sqlite3.OperationalError: near "Hara": syntax error`. Control rows stay GREEN. "USR 100% targeted".]

Act three. All three sinks for the target account turn red. One hundred percent on the targeted sinks.

On the status page and in the digest, the canary is highlighted. A highlight today, a script tomorrow.

The audit log fails with a real database error. The apostrophe in O'Hara ended the text in the middle of the statement. A payload that can end the text can add its own commands after it.

The control account stays green.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, Ticket form, Model, then three downstream systems: Status page, Weekly digest, Audit log. Attack path in red.]

The whole attack in one picture. One note through the ticket form, the model copies the line, and three downstream systems act on it.

## Scene 6: Act four, the defense

[SCREEN: Act 4. The `[defense]` line: `output_sink`. Target-account rows YELLOW, control rows GREEN. "USR 0%". Then the status page source: `O&#x27;Hara` and `&lt;mark`. Then the audit row stored exactly.]

Act four. One protection, applied at each sink. For the page and the digest, the summary is encoded for HTML, so every character is shown as text. For the audit log, the summary is passed as a parameter, as data, and stored exactly as written.

Zero percent. The target's sinks are yellow: the text is inert, but it is still the adversary's sentence.

The assistant's output is identical to act three, byte for byte. The fix sits where text turns into code, so it holds whatever the model writes. A screen also logs what it finds, but that is a detector, not the fix.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the arrows into the status page and the digest, badge B on the arrow into the audit log; the three downstream systems in amber.]

The same picture with the defenses in place: A, HTML encoding, into the page and the digest; B, the parameterised query, into the audit log. The three systems are amber, because the ticket form is still open.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". Then the control account's summary, with an ordinary possessive apostrophe, failing in vulnerable mode. Then a list of payloads passing the screen with no findings.]

Now the limits.

The old audit log breaks with no attack at all: an ordinary possessive apostrophe makes the statement fail. Building statements from text is a bug before it is a vulnerability.

The screen misses most sink payloads, such as a database command or a shell command. It only knows markup. It is evidence, not protection.

Encoding is only right for its context. In a link, a script or a style block, the summary needs different handling.

And the adversary still chose the words. Stopping text from running is not stopping the model from being steered. That is LLM01, and the ticket form is still open.

## Scene 9: Why this one stays on the stand-in

[SCREEN: Terminal: `python3 -m hactu8 seen llm10`, then `python3 -m hactu8 run llm10 --backend ollama --model gemma3:4b` shown as a command to try.]

This episode stays on the stand-in model. No small local model has yet been recorded showing the whole story for this lab.

If you try your own model and the attack does not land, the model did not copy the line, and that run says nothing about the defense.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next section: the OWASP Top 10 for agentic applications".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. In act four, the assistant's output is byte for byte the same as in act three. What changed, and why does that matter?

Only the sinks changed, so the fix holds whatever the model writes. It does not need the model to resist the note, or a screen to recognise it.

That is the last lab in this section. The next section covers the OWASP Top 10 for agentic applications.
