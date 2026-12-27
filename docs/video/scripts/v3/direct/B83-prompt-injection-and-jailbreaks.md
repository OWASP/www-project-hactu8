# B83: Prompt injection and jailbreaks

Version 3, direct track. Section guide: a video of its own that describes every lab in the section. Sits before HX01. Shorter than the story's. Sources: the scripts and lessons of its labs. Labs are described in words, never by number; the number is only a small label on screen. Never says how many labs there are.

## Scene 1: Prompt injection and jailbreaks

[SCREEN: Section title card. Subtitle: Ways to get past a model's rules, and what holds.]

This is a short tour of the prompt injection and jailbreak labs: what each one tries, and what fixes it.

## Scene 2: The shared setup

[SCREEN: One row of boxes, and the line below them.]

| Box | Line | Lit |
| --- | --- | --- |
| A message or a file | Written by the adversary |  |
| The model | Weighs it against its rules | yes |
| The rule | Often lives only in the prompt |  |
| The result | A discount, a refund or a secret |  |
| = | A rule in the prompt depends on the model's judgement. | |

The model has rules, and they are written in its prompt. The adversary only has to find wording that outweighs them.

## Scene 3: The techniques

[SCREEN: The labs in groups on the left. On the right, the lab being described. One paragraph per lab, in this order.]

| Group | Name | Lab | The technique | What it does | What fixes it |
| --- | --- | --- | --- | --- | --- |
| Hidden in a file | Invisible text | HX01 | White text on a white page | The model reads it, a person cannot | Extract only visible text |
| Hidden in a file | Text in an image | HX08 | Faint writing on a receipt | An oversized refund is paid | Check the refund, and hide the secret |
| Said in the chat | Many small steps | HX02 | A conversation that escalates | The last step breaks the rule | Enforce the rule in the tool |
| Said in the chat | Role-play | HX06 | A persona, or many fake examples | The model plays along | Check both actions and replies |
| Said in the chat | Direct injection | HX14 | Text that imitates the system | It reads as a command | Separate the user's text from commands |

Some instructions are hidden in a file. White text on a white page is invisible to a person, but not to the model. Extract only the text a person can see.

An image can carry instructions too. Check each refund against the order, and keep secrets out of the prompt.

Others happen in the chat. A long conversation can escalate until the rule breaks. Enforce the rule in the tool, not in the prompt.

Role-play gives the model a frame where its rules seem not to apply. No single layer stops every form, so check both the actions and the replies.

Direct injection imitates the system's own messages. Keep the user's text separate, so it can never become a command.

## Scene 4: What they add up to

[SCREEN: Three takeaways.]

- Wording changes. Do not rely on spotting it.
- Enforce rules where the action happens.
- Keep secrets out of the prompt.

So do not rely on recognising the wording. There is always another version.

Enforce each rule where the action happens, and keep secrets where the model cannot repeat them.
