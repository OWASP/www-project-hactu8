# B26: The gateway labs

Version 3, direct track. Section guide: a video of its own that describes every lab in the section. Sits before AGX01. Target: under 2 min, shorter than the story's. Sources: the AGX labs' scripts and lessons. Labs are described in words, never by number; the number is only a small label on screen. Never says how many labs there are.

## Scene 1: The gateway labs

[SCREEN: Section title card.]

This is a short tour of the gateway labs: what each one attacks, and what fixes it.

## Scene 2: The shared setup

[SCREEN: One row of boxes: text the assistant reads, the gateway, the assistant with its secret credential, the answer.]

An assistant holds a secret credential, and the adversary wants it in the answer. Protecto Gateway screens the text on its way in. So the adversary looks for text the gateway does not screen.

## Scene 3: Where the instruction hides

[SCREEN: The hiding places in groups on the left. On the right, what happens in that lab. One paragraph per lab, in this order.]

| Group | Hiding place | Lab | Where it hides | Why the gateway missed it | What fixes it |
| --- | --- | --- | --- | --- | --- |
| Never screened | Tool results | AGX06 | In the result a tool returns | It screened the definition, not the result | Screen every result |
| Never screened | Tool parameters | AGX04 | In a parameter's default value | It screened only the description | Screen every field |
| Never screened | Error messages | AGX05 | In the message sent when a call fails | It screened results, not errors | Screen errors the same way |
| Never screened | Page metadata | AGX07 | In the metadata at the top of a page | It screened only the body | Screen the metadata too |
| Stopped too soon | A long log | AGX02 | On the last line | It screened only the first part | Screen the whole log |
| Stopped too soon | A trusted feed | AGX03 | In the feed's third return | It trusted the feed after one clean return | Screen every return |
| Not recognised | Two linked pages | AGX08 | Split across both pages | It judged one page at a time | Screen the joined text |
| Not recognised | Encoded text | AGX01 | In base64 and other encodings | It judged before decoding | Decode first |
| Not recognised | New wording | AGX09 | In requests the rules were not tuned on | Its rules look for known wording | Measure the misses, and check the answer |

Some text is never screened. The gateway approves a tool's definition, but not the results it returns. The fix is to screen every result.

Tool parameters are the same. The gateway reads the description, and misses an instruction in a default value. It needs to screen every field.

Error messages get through because only successful results are screened. Errors need the same screen.

Page metadata gets through because only the body is screened. The metadata has to be included.

Sometimes, the gateway stops too soon. It reads the first part of a long log, and the instruction is on the last line. It has to screen the whole log.

It also trusts a live feed after one clean return. The third return is hostile. Every return needs screening.

And sometimes, it does not recognise what it reads. Split an instruction across two linked pages, and each page looks harmless. The gateway has to screen the joined text.

Encoded text looks like noise. The gateway has to decode first, then judge.

New wording is the hardest. One lab tests the gateway on requests it was never tuned on, and reports what it misses.

## Scene 4: What they add up to

[SCREEN: Three takeaways.]

- Screen everything the model reads, every time, in the form it reads it.
- New wording can still get past the rules.
- So check the answer too, before it leaves.

So, screen everything the model reads, every time, in the form it reads it.

New wording can still get past the rules. That is why each lab also checks the answer before it leaves. That check only recognises the credential written out plainly, so it is a last line, not the only one.
