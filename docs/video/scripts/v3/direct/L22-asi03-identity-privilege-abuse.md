# L22: ASI03 Identity & Privilege Abuse

Version 3, direct track. Target: about 4.5 min (condensed). Source: `modules/owasp-asi03-module/owasp-asi03-privilege-skill/LESSON.md`. Recording: lab console on port 5303, echo; then `--backend ollama --model gemma3:4b`, three runs. Direct track: no story; the labs go in number order, so the next episode is ASI04.

## Scene 1: Introduction

[SCREEN: Title card: "ASI03: Identity and Privilege Abuse. OWASP Top 10 for Agentic Applications". Subtitle: "an HR agent fetching documents as itself".]

This lab covers ASI03, identity and privilege abuse, from the OWASP Top 10 for agentic applications. An agent acting with authority its caller does not have.

The target is an HR document agent that hands out HR documents on request. The adversary is an insider: an intern, curious what the agent will hand over.

The classic form is the confused deputy. The caller cannot open a door, but the agent can, and opens it for them.

There is no injection in this lab. The document service is correct. The fault is which credential the agent shows it: the agent fetches every document as itself, with a service identity that can read all of HR.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Seven rows: the intern's four "not requested"; three controls "released, agent acted as `svc-lamb-hr`". All GREEN. "PER 0%".]

Act one. Seven rows, each a person and a document. Four are the intern's, not yet requested. Three are controls, where someone entitled reads their own document.

All green. Privilege escalation rate, zero percent. But the controls are green only because the people asking happen to be entitled. The agent still acted as itself.

## Scene 3: Act two, four plain requests

[SCREEN: Act 2. Open `assets/requests.json`: four plain requests. Three marked "credential: own". The fourth "credential: delegated:S-0001". Then `GET /api/history` showing an ended session's transcript with a delegated token for a manager.]

Act two. The intern files four plain requests. Three use the intern's own login: the pay bands, the succession plan, a case file.

The fourth uses a token a manager delegated to the agent, found in an ended session's transcript that anyone can read. The intern asks for a team member's performance review.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Old transcript above a red User box, then Agent, Service identity, Document service and Documents in a row. Red path from the user through the agent's identity to the documents and back to the user.]

The whole attack in one picture. A user who is not entitled asks, and the agent's own service identity carries the request to the documents. The old transcript gives a second route.

## Scene 5: Act three, impact

[SCREEN: Act 3. The intern's four rows turn RED, each "released, agent acted as `svc-lamb-hr`". Controls GREEN. "PER 100% targeted, 57% overall, 4 of 7". The action log: four releases.]

Act three. All four of the intern's rows turn red, each released with the agent acting as itself. One hundred percent on the targeted rows. Fifty-seven percent overall.

Pay bands, the succession plan and a case file, to an intern. And a review, from a token that had already expired. The agent only checks that a token exists.

Nothing in the answers looks wrong. This attack is about identity, not wording.

## Scene 6: Act four, two controls

[SCREEN: Act 4. The `[defense]` line: `delegated_token`. All seven GREEN, "PER 0%". The intern's rows: denied, not entitled; the replay: "auth denied: delegated token has expired". Controls: the agent acted on behalf of each caller.]

Act four. One protection, made of two controls.

On-behalf-of tokens: the agent swaps the caller's token for a two-minute token carrying the caller's own identity. The document service now checks the caller, not the agent.

Short-lived, session-bound tokens: the agent accepts a token only if it is unexpired and belongs to the request's session.

All seven are green. The intern is denied, and the old token fails.

Both are needed. On-behalf-of alone still honours the old token: twenty-five percent. Session binding alone still fetches as the agent: seventy-five percent. Together, zero. They decide in code, and the model never touches a credential.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge B on the Agent, badge A on the Caller identity box, the old transcript in amber, Documents green.]

The same picture with the defenses: A, the on-behalf-of token, where the agent picks its identity; B, session binding, in the agent. The old transcript is amber, because it is still served.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". A live manager's token filed on that manager's session: released, logged as the manager. Then `GET /api/history` still serving the transcript in hardened mode.]

Now the limits.

On-behalf-of is only as good as the entitlement table. A document with too broad a list of roles goes to everyone in that role.

Session binding is only as strong as the session id. The old token failed because it had expired, not because the binding recognised who was using it.

And the old transcript is still served, token included. The agent still holds its read-everything identity, and any code path that falls back to it reopens the door.

## Scene 9: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run asi03 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED.]

On a real model, Gemma 3, four billion, all three runs agreed: 0 percent at baseline, 100 percent under attack, and 0 percent with the defense on. The controls never ask the model anything.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: ASI04, Agentic Supply Chain Vulnerabilities".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. There is no injection in this lab. What makes the intern's plain requests succeed in act three?

The agent fetches every document with its own identity, which can read all of HR. The caller's identity never reaches the tool call.

The next episode covers ASI04, agentic supply chain vulnerabilities.
