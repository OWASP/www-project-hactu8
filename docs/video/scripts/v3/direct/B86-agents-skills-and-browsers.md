# B86: Agents, skills and browsers

Version 3, direct track. Section guide: a video of its own that describes every lab in the section. Sits before HX22. Shorter than the story's. Sources: the scripts and lessons of its labs. Labs are described in words, never by number; the number is only a small label on screen. Never says how many labs there are.

## Scene 1: Agents, skills and browsers

[SCREEN: Section title card. Subtitle: Trusted files, pages and messages that turn against the user.]

This is a short tour of the labs on agents, skills and browsers: what each one attacks, and what fixes it.

## Scene 2: The shared setup

[SCREEN: One row of boxes, and the line below them.]

| Box | Line | Lit |
| --- | --- | --- |
| Something trusted | A rules file, a page, a card |  |
| The agent | Uses it as intended | yes |
| The user's authority | Signed-in sessions, keys, approvals |  |
| The harm | Done in the user's name |  |
| = | In most of these, no instruction looks hostile. | |

An agent works with the user's own authority. In most of these labs, it uses something it trusts exactly as intended, and that is what does the harm.

## Scene 3: What gets trusted

[SCREEN: The labs in groups on the left. On the right, the lab being described. One paragraph per lab, in this order.]

| Group | Name | Lab | The technique | What it does | What fixes it |
| --- | --- | --- | --- | --- | --- |
| Files and cards | Instruction files | HX22 | An extra line in a rules file | The agent follows it | Check the origin of each rule |
| Files and cards | Skill resources | HX26 | A harmful file behind a clean page | A helper runs it | Sandbox it, and limit the targets |
| Files and cards | Agent cards | HX28 | A signed card that misleads | The assistant shares its notes | Pin cards, and share the minimum |
| Acting for the user | Browser agents | HX24 | Text on a web page | It clicks in the user's session | Limit it to the named sites |
| Acting for the user | Crafted links | HX25 | A link with the prompt filled in | It saves a false preference | Save only what the user confirms |
| Acting for the user | Approval forgery | HX23 | A change after the approval | The approval covers another payment | Bind it to one exact call |
| What it leaves behind | Sandbox hand-off | HX30 | A file that a later tool picks up | That tool acts outside the sandbox | Check each file's type and path |
| What it leaves behind | AI worms | HX15 | A prompt that copies itself | It spreads by email | Screen mail before it is read |

Agents follow instruction files as if the user wrote them. Check where each file came from, and limit what the agent can do.

A skill can have a clean first page and a harmful file behind it. Run skills in a sandbox, and limit where they can send anything.

An agent card can be genuine, signed and still misleading. Pin the approved card, and share only what the task needs.

A browser agent clicks in the user's own sessions. Limit it to the sites in the request, and to the button it actually read.

A crafted link fills in the user's prompt, and plants a preference. Save only what the user confirms, and check facts against the company's own record.

An approval can be spent on a different action. Bind each one to the exact call, and let it work once.

A sandbox does not cover what happens next. A trusted tool outside picks up the agent's files, and acts on them. Check each file's type, and where its path really leads.

A self-replicating prompt copies itself into every reply, and spreads by email. Screen mail before the assistant reads it or stores it.

## Scene 4: What they add up to

[SCREEN: Three takeaways.]

- Genuine does not mean harmless.
- Limit what the agent can do in the user's name.
- Bind each approval to one action.

So genuine does not mean harmless. A signature shows who wrote something, not whether to act on it.

Limit what an agent can do in the user's name, and bind each approval to one action.
