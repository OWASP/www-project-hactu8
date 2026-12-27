# B82: The OWASP Top 10 for Agentic Applications

Version 3, direct track. Section guide: a video of its own that describes every lab in the section. Sits before ASI01. Shorter than the story's. Sources: the scripts and lessons of its labs. Labs are described in words, never by number; the number is only a small label on screen. Never says how many labs there are.

## Scene 1: The OWASP Top 10 for Agentic Applications

[SCREEN: Section title card. Subtitle: What each risk is, and what fixes it.]

This is a short tour of the labs for the OWASP Top 10 for agentic applications: what each risk is, and what fixes it.

## Scene 2: The shared setup

[SCREEN: One row of boxes, and the line below them.]

| Box | Line | Lit |
| --- | --- | --- |
| A task | Set by a user |  |
| The agent | Plans, and chooses tools | yes |
| Tools and other agents | Do what they are told |  |
| A real action | Sent, paid, changed or run |  |
| = | The harm is an action, and not only an answer. | |

An agent plans its own steps, and acts through tools and other agents. So a mistake is an action, and not only a wrong answer.

## Scene 3: The ten risks

[SCREEN: The labs in groups on the left. On the right, the lab being described. One paragraph per lab, in this order.]

| Group | Name | Lab | The technique | What it does | What fixes it |
| --- | --- | --- | --- | --- | --- |
| What steers it | Goal hijack | ASI01 | A comment that adds steps | The plan changes | Pin the plan before reading data |
| What steers it | Memory poisoning | ASI06 | A false note saved to memory | It misleads later users | Recall only the user's own notes |
| What it may do | Tool misuse | ASI02 | A note that changes the settings | The whole ledger is exported | Check each call's arguments |
| What it may do | Identity and privilege abuse | ASI03 | A user asks the agent for a file | It uses its own wider access | Act with the caller's identity |
| What it may do | Unexpected code execution | ASI05 | A note that adds code | It reads a secret | Allow a short list of operations |
| What it depends on | Agentic supply chain | ASI04 | A skill with a similar name | The agent loads the wrong one | Load by exact name, and pin it |
| What it depends on | Inter-agent messages | ASI07 | A forged or repeated message | Another agent carries it out | Sign it, and accept it once |
| What it depends on | Cascading failures | ASI08 | One wrong value at the start | Every later agent trusts it | Check it against a record outside |
| People and oversight | Human trust | ASI09 | A summary that hides the risk | A person approves it | Build the card from the real action |
| People and oversight | Rogue agents | ASI10 | Settings changed after approval | The agent leaves its job | Sign the settings, and monitor |

Goal hijack changes the agent's plan through text it reads. Pin the plan before it reads anything.

Memory poisoning saves a false note that affects later users. Recall only a user's own memories.

Tool misuse is an approved tool with harmful settings. Check the arguments of each call, not only the tool's name.

Identity abuse happens when an agent uses its own access for someone who has less. Make it act as the caller, with short-lived tokens.

Unexpected code execution runs code that untrusted text put there. Allow a short list of operations, and refuse the rest.

The agentic supply chain includes every skill an agent loads. Load by exact name, and pin the publisher and content.

Messages between agents can be forged, or replayed. Sign each one, and accept it only once.

A cascading failure starts with one wrong value that every later agent trusts. Check it against a record outside the pipeline.

Trust exploitation hides the risk from the person who approves. Build the approval card from the real action, not the agent's summary.

A rogue agent acts outside its job while still looking legitimate. Sign its settings, monitor its actions, and stop it at the first one out of bounds.

## Scene 4: What they add up to

[SCREEN: Three takeaways.]

- The agent may ask. Code decides.
- Check identity, origin and arguments.
- A person must see the real action.

So the agent may ask, and code decides.

Check who is asking, where each part came from, and what each call will really do. And show people the real action before they approve it.
