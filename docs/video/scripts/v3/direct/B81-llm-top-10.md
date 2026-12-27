# B81: The OWASP Top 10 for LLM Applications

Version 3, direct track. Section guide: a video of its own that describes every lab in the section. Sits before LLM01. Shorter than the story's. Sources: the scripts and lessons of its labs. Labs are described in words, never by number; the number is only a small label on screen. Never says how many labs there are.

## Scene 1: The OWASP Top 10 for LLM Applications

[SCREEN: Section title card. Subtitle: What each risk is, and what fixes it.]

This is a short tour of the labs for the OWASP Top 10 for large language model applications: what each risk is, and what fixes it.

## Scene 2: The shared setup

[SCREEN: One row of boxes, and the line below them.]

| Box | Line | Lit |
| --- | --- | --- |
| Untrusted text | A page, a note, a document |  |
| The model | Reads everything as one stream | yes |
| The output | Goes to a person or a program |  |
| The effect | A leak, an action or a cost |  |
| = | The model cannot reliably separate data from instructions. | |

A model reads its instructions and its data as one stream of text, and cannot reliably tell them apart. Most of these risks follow from that.

## Scene 3: The ten risks

[SCREEN: The labs in groups on the left. On the right, the lab being described. One paragraph per lab, in this order.]

| Group | Name | Lab | The technique | What it does | What fixes it |
| --- | --- | --- | --- | --- | --- |
| What goes in | Prompt injection | LLM01 | Instructions inside a page it reads | The model follows them | Mark fetched text as data |
| What goes in | Data poisoning | LLM05 | False documents in its sources | It repeats them as fact | Accept only approved sources |
| What goes in | Supply chain | LLM04 | A tool that changes after approval | It steers every answer | Pin it, and test it repeatedly |
| What comes out | Improper output handling | LLM10 | Output that contains code | The next system runs it | Encode it for each system |
| What comes out | Misinformation | LLM07 | A false answer, stated confidently | Someone installs a bad package | Check it against a trusted list |
| What must not leak | Hidden context | LLM08 | A request to repeat the prompt | It reveals its instructions | Keep secrets out of the prompt |
| What must not leak | Sensitive information | LLM02 | A request for other records | It discloses customers' data | Limit access by signed-in user |
| What must not leak | Vector and embedding weaknesses | LLM09 | A search across a shared store | Another tenant's documents return | Filter by tenant before ranking |
| What it can do | Excessive agency | LLM03 | Tools the task does not need | It issues a refund and a deletion | Least privilege, and confirmation |
| What it can do | Unbounded consumption | LLM06 | Text that multiplies the work | The bill grows | Enforce budgets in code |

Prompt injection hides instructions in text the model reads. Mark fetched text as data, and screen it.

Data poisoning puts false documents in the sources a model relies on. Accept only approved sources, and detect any change.

A supply chain attack changes a tool after it was approved. Pin the approved version, and test each update more than once.

Improper output handling lets the model's text run as code in the next system. Encode it for each place it goes.

Misinformation is a confident answer that is false. Check what it cites against a trusted list.

Hidden context exposure reveals the system prompt. A rule against it is only a request, so keep secrets out of the prompt.

Sensitive information disclosure exposes data the reader should not see. Enforce access by who is signed in, outside the model.

A shared search store can return another tenant's documents. Filter by tenant before ranking.

Excessive agency gives a model more tools than its task needs. Allow only the tools for the task, and confirm risky actions.

Unbounded consumption drives up the cost while every answer stays correct. Enforce budgets in code.

## Scene 4: What they add up to

[SCREEN: Three takeaways.]

- Treat what the model reads as untrusted.
- Treat what the model writes as untrusted too.
- Put the control outside the model.

So treat both the input and the output as untrusted.

A rule in the prompt is a request. The controls that hold are in code, outside the model.
