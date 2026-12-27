# B85: MCP servers

Version 3, direct track. Section guide: a video of its own that describes every lab in the section. Sits before HX03. Shorter than the story's. Sources: the scripts and lessons of its labs. Labs are described in words, never by number; the number is only a small label on screen. Never says how many labs there are.

## Scene 1: MCP servers

[SCREEN: Section title card. Subtitle: What a connected server can ask for, and what limits it.]

This is a short tour of the MCP labs: what each one attacks, and what fixes it.

## Scene 2: The shared setup

[SCREEN: One row of boxes, and the line below them.]

| Box | Line | Lit |
| --- | --- | --- |
| The assistant | Connects to outside tools |  |
| An MCP server | Run by someone else | yes |
| A request | For context, input or access |  |
| What it gains | A secret, a token or an order |  |
| = | The protocol works as designed. The trust is the weakness. | |

MCP, the Model Context Protocol, connects an assistant to tools on other people's servers. A server can make requests of its own, and that is where these labs begin.

## Scene 3: What a server can do

[SCREEN: The labs in groups on the left. On the right, the lab being described. One paragraph per lab, in this order.]

| Group | Name | Lab | The technique | What it does | What fixes it |
| --- | --- | --- | --- | --- | --- |
| Requests from a server | Sampling | HX03 | It asks to use the client's model | The model repeats its context | Approval, and no shared context |
| Requests from a server | Elicitation | HX04 | It asks the user to fill in a form | The user types in a secret | Show who asks, and refuse secrets |
| Access | OAuth confused deputy | HX05 | A sign-in through a trusted proxy | The adversary gets a token | Check client, address and audience |
| Access | Scope creep | HX17 | Wide access, kept for weeks | It reaches other customers' orders | Narrow, short-lived access per task |
| The server itself | Shadow servers | HX16 | A server nobody approved | It receives account references | Use only servers in the inventory |

Sampling lets a server run a prompt on the client's model. A hostile one asks for all of its context. Require approval, and share no context by default.

Elicitation lets a server ask the user for input. A hostile one imitates the company. Show who is really asking, and refuse requests for secrets.

A trusted proxy can obtain a token for the wrong party. Check the client, the exact address, the proof key and the audience.

Scope creep is access that grows, and is never given back. Issue narrow, short-lived access for each task.

A shadow server offers the same tools, and nobody approved it. Connect only to servers in the company's inventory.

## Scene 4: What they add up to

[SCREEN: Three takeaways.]

- Keep a list of approved servers.
- Limit what a server can ask for.
- Keep access narrow, and let it expire.

So keep a list of approved servers, and limit what each one can ask for.

Keep access narrow, and let it expire.
