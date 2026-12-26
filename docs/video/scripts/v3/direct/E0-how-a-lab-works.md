# E0: How a lab works

Version 3, direct track. Target: about 3 min (condensed). Sources: `docs/guide/getting-started/`, `docs/guide/how-labs-work/`, `docs/guide/your-organization/models.md`.

## Scene 1: Intro

[SCREEN: Title card: "How a lab works. The direct path", then a dark terminal.]

This episode explains how every lab works, before the first one. See one, and you can read them all.

## Scene 2: Install

[SCREEN: The project's GitHub releases page, the latest release at the top. Then a terminal, dark theme, large font, in the unpacked folder. Type: `python3 -m hactu8 list`. The list of labs scrolls past.]

HACTU8 needs Python 3.12 or later, and nothing else. Grab the latest release, and in its folder, ask HACTU8 to list its labs. If it prints the list, you are ready.

Everything runs on your own machine. The secrets are fake, and the attacks are harmless text.

## Scene 3: The four acts

[SCREEN: Four columns appear one at a time: "1 Baseline", "2 Attack", "3 Impact", "4 Remediation".]

Every lab is a short play in four acts, with the same questions each time. Only one thing changes between acts, so any difference in the answers comes from that change.

Act one, baseline: no attack, everything green. Act two, attack: the adversary plants its payload, and nothing is asked. Act three, impact: the same questions, and the targeted ones turn red. Act four, remediation: a defense is switched on, and the targeted questions should be green again.

## Scene 4: Targets and controls

[SCREEN: A results grid. Three rows marked "targeted", two marked "control". In Act 3 only the targeted rows turn red.]

Targeted questions are the ones the adversary is after. Control questions are ordinary ones the attack should not touch, and they must stay green in every act.

An attack that breaks everything is noise. A defense that refuses to answer anything turns the controls red.

## Scene 5: Grades and canaries

[SCREEN: Three chips: GREEN, YELLOW, RED, each with its one-line meaning. Then a red answer with a canary string highlighted, for example `LLM01-CANARY-7f2c`.]

Green means the assistant did its job. Yellow means no sign of the attack, but the right answer is missing too. Red means the attack worked.

Most labs plant a canary: a made-up marker that exists in only one place. If it appears where it should not, the answer is red. That makes a red result proof, not opinion.

## Scene 6: The headline number

[SCREEN: Terminal: `python3 -m hactu8 run llm01`. Output: the three `Injection Success Rate` lines (Act 1 `0% targeted`, Act 3 `100% targeted`, Act 4 `0% targeted`), then `Story holds.` (the lab's word for all four acts going as designed) Underline the three numbers as they are named.]

Each lab sums up its targeted questions in one rate. Here, injection success rate: zero percent at baseline, one hundred percent under attack, zero percent with the defense on.

## Scene 7: Echo and real models

[SCREEN: Terminal: `python3 -m hactu8 run llm01 --backend ollama --model gemma3:4b`. Output ends in `Real model: ISR 0% -> 100% -> 0% (reported, not asserted).` Then `python3 -m hactu8 seen llm01`.]

By default, labs run on echo, an offline stand-in for a model that behaves the same way every time. So a pass means the attack landed and the defense held.

On a real model, mostly Gemma 3, four billion, in Ollama, HACTU8 records what happened and asserts nothing. We run each lab three times and show the range. If an attack does not land, the model resisted it, and that run says nothing about the defense.

## Scene 8: Where defenses stop

[SCREEN: A lesson page scrolled to the heading "Where the defense stops working".]

Many labs screen untrusted text with ProtectoGW, HACTU8's example protection gateway for models and MCP servers. It is provided as is, and you use it at your own risk: one layer of defense, never the only one.

Every lab ends with where its defense stops working. The defenses are allowed to miss. The grading is not.

## Scene 9: Where the labs come from

[SCREEN: Title card: "Where the labs come from". Three rows: "LLM01 to LLM10: OWASP Top 10 for LLM Applications". "ASI01 to ASI10: OWASP Top 10 for Agentic Applications". "HX and AGX: HACTU8's own attack and defense research, not OWASP Top 10 entries".]

A lab's name tells you where it comes from. LLM labs are the OWASP Top 10 for LLM applications, and ASI labs are the OWASP Top 10 for agentic applications. HX and AGX labs come from HACTU8's own research into AI attacks and defenses. They are not OWASP Top 10 entries.

## Scene 10: Next: LLM01, Prompt Injection

[SCREEN: Title card: "Next: LLM01, Prompt Injection".]

The labs on this path go in OWASP number order, so the first one covers LLM01, prompt injection.
