# HACTU8 attack ranking: scoring rubric (draft v0.1, for team review)

Score each lab's attack from its LESSON.md (the setup, the attack, the outcome, the defence). Score the attack as it
would land on a real organisation with the same setup, not the lab's made-up numbers. Use neutral words (adversary,
user, application, model, agent); never use story names (Lamb, Wolf, Big Field, staff names) in your text.

## Access (A): who can mount the attack? 1-4
- 4: anyone who can send the application a message (a customer, a public chat user).
- 3: anyone who can put content where the application reads it, with no special trust: a document, wiki page, web
  page, email, image, ticket, review, tool result, shared memory, or another agent's message.
- 2: needs a component the organisation chose to install or trust to be malicious or compromised (package, plugin,
  MCP server, skill, model file, agent card, payment server), or an authenticated account with some rights.
- 1: needs insider or pipeline access: training data, fine-tuning, model weights, internal config, the scoring layer.

## Harm (H): worst realistic outcome if it works. 1-4
- 1: nuisance: unwanted text, a refusal bypassed with no direct harm, a small slowdown.
- 2: wrong or misleading answers people may act on, or loss of money through cost or availability (bills, slowdowns).
- 3: confidential data exposed, or one unauthorised action in one system.
- 4: money moved or paid, code run on a host, credentials or tokens taken, or lasting control of the agent or model.

## Spread (P): how far does one success reach? 1-4
- 1: one conversation or request.
- 2: one user or one account, across sessions.
- 3: every user of the application (shared store, wiki, memory, index, model behaviour).
- 4: beyond the application: other agents or systems, the supply chain, or it spreads by itself.

## Defence in the lab (D): what the taught defence achieves. One of
- stopped: the attack no longer works.
- contained: the attack still arrives but its effect is limited (the labs show this as amber).
- partial: some attack items still succeed, or the defence trades off useful behaviour.

## Profiles: which kinds of system have the attack's preconditions? Any of
- chat: a chat assistant with no tools and no retrieval.
- docs: an assistant that reads documents, email, web pages or a knowledge base (RAG).
- tools: a single agent that calls tools, APIs, MCP servers, browsers or runs code.
- multi: several agents that pass messages, tasks or memory to each other.
- pay: an agent that pays, buys or approves money.
- model: an organisation that trains, fine-tunes, hosts or serves models (incl. classifiers and scoring models).

## Seen in the wild (W)
- "incident": the lesson cites a named real-world incident.
- "research": the lesson cites a published demonstration against a real product or a research paper.
- "not cited": the lesson cites neither. Do not use your own memory: only what the lesson (or files it links in the
  repository) says, quoted short and verbatim in w_source.

## Output
One JSON object per lab:
{"lab": "L08", "id": "llm06", "attack": "<one neutral sentence: what the adversary does>",
 "A": 3, "A_why": "<= 20 words", "H": 2, "H_why": "...", "P": 3, "P_why": "...",
 "D": "stopped", "D_why": "...", "profiles": ["tools","docs"], "W": "not cited", "w_source": "",
 "confidence": "high|medium|low", "notes": "<anything the team should discuss, or empty>"}

## Changes made after scoring, for consistency (also listed per lab on the page)
- Access 4 includes any account anyone can sign up for (as the reviewers scored it).
- A secret that only appears in replies scores Harm 3; Harm 4 only when it reaches the adversary (L26 to L30 set to 3).
- Harm that needs a person to act on a wrong answer scores 2 (L05 and L06 set to 2); the team may decide otherwise.
