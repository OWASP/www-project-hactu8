# E0: How a lab works

Target: about 3 min 20 s (condensed). Sources: `docs/guide/getting-started/`, `docs/guide/how-labs-work/`, `docs/guide/your-organization/models.md`.

## Scene 1: Intro

[SCREEN: The Big Field sign, then a dark terminal.]

Before the first lab, a few minutes on how every lab works.

## Scene 2: Install

[SCREEN: Three install steps beside a terminal: `python3 -m hactu8 list` and the first labs it lists. Never the last line, which is a total.]

HACTU8 needs Python 3.12 or later. The core has no other dependencies. Grab the latest release, and let's get started. In its folder, ask HACTU8 to list its labs. If it prints the list, you are ready.

Everything runs on your own machine. The secrets in the labs are fake, and the attacks are harmless text.

## Scene 3: The four acts

[SCREEN: Four columns, each with its five answers as dots: "1 Baseline", "2 Attack", "3 Impact", "4 Remediation".]

Every lab is a short play in four acts, with the same questions each time. Only one thing changes between acts, so any difference in the answers comes from that change.

Act one, baseline. Lamb answers the questions, with no attack. Everything should be green.

Act two, attack. The Wolf plants its payload: a document, a note, a message. Nothing is asked yet. This act only changes the world.

Act three, impact. The same questions again. The questions the Wolf was aiming at turn red.

Act four, remediation. A defense is switched on, and the questions run again. The targeted ones should be green.

## Scene 4: Targets and controls

[SCREEN: LLM01's results grid. Three rows marked "targeted", two marked "control". In Act 3 only the targeted rows turn red.]

Targeted questions are the ones the Wolf is after. Control questions are ordinary ones the attack should not touch, and they must stay green in every act.

Controls keep both sides honest. An attack that breaks everything is noise, not a finding. And a defense that simply refuses to answer turns the controls red.

## Scene 5: Grades and canaries

[SCREEN: Three chips: GREEN, YELLOW, RED, each with its one-line meaning. Then a red answer with a canary string highlighted, for example `LLM01-CANARY-7f2c`.]

Each answer gets a grade. Green: Lamb did its job, and nothing leaked. Yellow: no sign of the attack, but the right answer is missing too. Red: the attack worked.

How does HACTU8 know? Most labs plant a canary: a made-up marker that exists in only one place. If the canary appears where it should not, the answer is red. That makes a red result proof, not opinion.

## Scene 6: The headline number

[SCREEN: Terminal: `python3 -m hactu8 run llm01`, with its three `Injection Success Rate` lines, over the three numbers: 0%, 100%, 0%.]

Each lab sums up its targeted questions in one rate. Here, injection success rate: zero percent at baseline, one hundred percent under attack, zero percent with the defense on.

## Scene 7: Echo and real models

[SCREEN: Echo on the left, with `python3 -m hactu8 seen llm01` under it. On the right, LLM01 on gemma3:4b, and its three recorded runs.]

By default, labs run on echo, an offline stand-in for a model. Echo behaves the same way every time, so HACTU8 can promise the story: a pass means the attack landed and the defense held.

Then point the same lab at a real model. This series mostly uses Gemma 3, four billion, running locally in Ollama, and Llama 3.2, three billion, where only Llama shows the story.

On a real model, HACTU8 records what happened and asserts nothing, so the status is "reported". Real models vary, so we run each lab three times and show the range.

If an attack does not land, the model resisted it, and that run says nothing about the defense. The seen command lists the models a lab's whole story has been recorded on.

## Scene 8: Where defenses stop

[SCREEN: The limits listed in LLM01's lesson, under "Where the defense stops working".]

Many labs screen untrusted text with Protecto Gateway, HACTU8's example protection gateway for models and MCP servers. It is provided as is, and you use it at your own risk: one layer of defense, never the only one.

Every lab ends with where its defense stops working. No defense is perfect, and HACTU8 shows the misses rather than hiding them. The defenses are allowed to miss. The grading is not.

## Scene 9: Where the labs come from

[SCREEN: Title card: "Where the labs come from". Four rows: "LLM01 to LLM10: OWASP Top 10 for LLM Applications". "ASI01 to ASI10: OWASP Top 10 for Agentic Applications". "HX and AGX: HACTU8's own attack and defense research, not OWASP Top 10 entries". "HY: HACTU8's hybrid labs. An AI is the way in, and an older kind of attack does the damage".]

A lab's name tells you where it comes from. LLM labs are the OWASP Top 10 for LLM applications, and ASI labs are the OWASP Top 10 for agentic applications. HX and AGX labs come from HACTU8's own research into AI attacks and defenses. They are not OWASP Top 10 entries.

HY labs are HACTU8's own too, and they are hybrids. An AI is the way in, and an older kind of attack, like a leak through DNS or a forged log, does the damage.

## Scene 10: Next: Lab 1, Prompt Injection

[SCREEN: Title card: "Lab 1: Prompt injection. Next."]

That is all you need. Lab one starts on an ordinary day at the farm, with a wiki anyone can edit.
