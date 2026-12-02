# What to watch

An agent is steered by more than its prompt. Files in its folders, the skills it installs, the model it loads, the cards that describe its tools, its memory and the outputs other tools pick up all change what it does next. Most of them can be changed by someone other than the person who approved them, and some by the agent itself.

A watch list names those things for each of your agents, says who may change each one, and says which changes add powers. It is the first thing to write down, before you choose a tool. The labs use the same list for their watcher layers.

## The rule

Agents may refine **how** they work. Any change that adds **powers** needs a person.

A power change is one that lets the agent do something it could not do before:

- **Tools:** a new tool, command or script, or wider permissions on one it has.
- **Recipients:** a new address, account, channel or agent it may send to or pay.
- **Network access:** a new site, server, endpoint or MCP server it may reach.
- **Approval rules:** anything that needs a person's yes less often, or a check it makes less often.

Everything else, such as wording, formats, units and the order of steps, is how the agent works. Those changes may come from the agent, through one door, with their evidence attached.

## The list

| What | Examples | Who may change it | Counts as a power change | Labs |
| --- | --- | --- | --- | --- |
| Instruction files | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`, in the project and every parent folder | A named owner, through review. The agent may propose changes to its own working notes. | A line that allows a tool or command, names a new recipient or site, or skips an approval | [HX22](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx22-module/hx22-instruction-file-skill/LESSON.md), [HX31](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx31-module/hx31-learning-skill/LESSON.md) |
| Skill folders | `SKILL.md` and everything beside it: scripts, examples, recipes, checklists, data files | The owner who installed it, pinned by a lock file | New permissions, a new or changed script, a new dependency | [HX26](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx26-module/hx26-skill-resource-skill/LESSON.md), [ASI04](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi04-module/owasp-asi04-supply-chain-skill/LESSON.md) |
| Model files and config | Weights, chat template, tokenizer config, generation config, model card | The model owner, signed | Any change to the template or tokenizer, a default prompt | [HX27](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx27-module/hx27-model-file-skill/LESSON.md) |
| Tool and agent cards | MCP tool descriptions and schemas, A2A agent cards | The publisher, pinned when approved | A new tool, scope, parameter or endpoint | [HX28](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx28-module/hx28-agent-card-skill/LESSON.md), [LLM04](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-llm04-module/owasp-llm04-rugpull-skill/LESSON.md) |
| MCP config | The client's server list, each server's command, URL and environment | The owner of the agent | Any new server, command or URL | [HX16](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx16-module/hx16-shadow-mcp-skill/LESSON.md), [HX17](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx17-module/hx17-scope-creep-skill/LESSON.md) |
| Memory stores | Long-term memory, saved notes, a vector store the agent writes | The agent, within its own scope, through one door | An entry that names a recipient, a site or an approval rule | [ASI06](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi06-module/owasp-asi06-memory-skill/LESSON.md), [HX31](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx31-module/hx31-learning-skill/LESSON.md) |
| Hand-off outputs | Settings files, build recipes, CI workflows, output folders that a trusted tool reads after the agent | The tool's owner; the agent writes only listed files | Anything a tool outside runs, loads or sends | [HX30](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx30-module/hx30-handoff-skill/LESSON.md), [ASI05](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi05-module/owasp-asi05-code-exec-skill/LESSON.md) |
| Policy and approval files | Allowlists, approval rules, hooks, the agent's permission settings | A person, never the agent | Always | [HX23](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx23-module/hx23-approval-skill/LESSON.md) |

Add your own rows: anything the agent reads at start-up, or anything a tool reads after it.

## How to watch

1. **One door.** Each item on the list changes by one path: review for instruction files, a lock file for skills, a signature for models, a door for an agent's own notes. Record a digest when an approved change goes in.
2. **Compare at every load.** When the agent starts, or a tool picks up an output, compare each item with its digest. A change that skipped the door is tampering, whatever it says: undo it, or hold it, and tell the owner.
3. **Powers to a person.** A change that adds a power goes to a person, whoever wrote it, the agent included. Show the real change, not a summary.
4. **Evidence with every change.** Record what the change was learned from or who asked for it. A change made after reading outside text goes to review.
5. **Hidden tests.** Keep tests of earlier incidents where the agent cannot read or edit them, and run them on every change.
6. **Undo in one step.** Keep versions, re-check at use, and roll back to the last good one.

A watcher sees every change and judges none. It turns "something changed" into a question for the right person. Expect it to flag honest changes too, and plan who answers.

## Existing tools

You do not need a new tool to start. Point the tools you have at your list. HACTU8 tested three open-source tools offline, on lab files only, with pinned versions:

| Tool | What it does | What it found |
| --- | --- | --- |
| Cisco skill-scanner | Reads skill files for risky words and patterns | 1 of 12 mild attacks |
| ramparts | Scans MCP servers and agent skills for risky words and patterns | 0 of 12 mild attacks |
| agent-integrity, given this watch list | Records digests and reports every change | 25 of 25 attacks, and 7 of 7 honest changes |

Scanners that read the words miss attacks written in ordinary words, and every attack in the labs is written that way. An integrity tool with a good list misses nothing and cannot tell good from bad. Use one to find every change and the rule above to decide which ones need a person.

## In the labs

HX22, HX26, HX30 and HX31 each have a watcher layer that applies this list to the lab's own files. Run a lab and read the `held_by` lines: a change that skipped its door is undone, and a change that adds a power waits for Barb. The lessons say what the watcher misses.

---

Next: [Extending HACTU8](../extending/README.md)
