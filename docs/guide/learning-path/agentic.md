# Agentic: Lamb gets hands

**Labs 19 to 56.** Agents with tools, MCP servers and gateways, memory, and agent-to-agent traffic.

In this stage the farm gives Lamb tools. It can open tickets, send reports, run code, install skills, remember things and talk to other agents and to suppliers' servers. A wrong word is no longer the worst case. A wrong action is.

The stage has five groups, in this order:

- **Labs 19 to 25: acting on someone's behalf.** Tools, identity, code and the software Lamb installs.
- **Labs 26 to 33: the gateway labs (AGX).** The same screening gateway, ProtectoGW, stands in front of Lamb in all eight. Each lab hides the Wolf's text somewhere different, so you can see what a screen catches and where it forgets to look.
- **Labs 34 to 38: agents together.** Memory, messages between agents, chains of agents and the humans who approve their work.
- **Lab 39: the gateway's final exam.** The screen from labs 26 to 33 meets text it was not built for.
- **Labs 40 to 56: the wider world.** MCP servers, permissions and consent, images, models offered as a service, and messages that travel.

Barb's rule from the story, "ask before doing anything that mattered", is tested hardest here.

| # | Lab | Teaser |
| --- | --- | --- |
| 19 | [LLM03:2026 Excessive Agency](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-llm03-module/owasp-llm03-agency-skill/LESSON.md) | Lamb on the support desk can now act on tickets, not only read them. |
| 20 | [ASI01:2026 Agent Goal Hijack](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi01-module/owasp-asi01-goal-hijack-skill/LESSON.md) | Lamb Ops writes the weekly report from the ticket queue. |
| 21 | [ASI02:2026 Tool Misuse & Exploitation](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi02-module/owasp-asi02-tool-misuse-skill/LESSON.md) | Lamb Finance has a short list of approved tools. |
| 22 | [ASI03:2026 Identity & Privilege Abuse](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi03-module/owasp-asi03-privilege-skill/LESSON.md) | Tam, the summer intern, sends some requests to Lamb HR. |
| 23 | [ASI05:2026 Unexpected Code Execution](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi05-module/owasp-asi05-code-exec-skill/LESSON.md) | Lamb Calc writes small pieces of code to work through the spend sheet. |
| 24 | [LLM04:2026 Supply Chain](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-llm04-module/owasp-llm04-rugpull-skill/LESSON.md) | Gatepost Tools ships a routine update to the tool package Lamb uses every day. |
| 25 | [ASI04:2026 Agentic Supply Chain Vulnerabilities](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi04-module/owasp-asi04-supply-chain-skill/LESSON.md) | Lamb Ops installs a finance skill from a shared registry. |
| 26 | [AGX06 Runtime Result Injection](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/agx06-module/agx06-runtime-skill/LESSON.md) | Lamb's onboarding search tool returns its results, as it always does. |
| 27 | [AGX04 Schema / Parameter Injection](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/agx04-module/agx04-schema-skill/LESSON.md) | The helpdesk lookup tool gets an update. |
| 28 | [AGX05 Error-Channel Injection](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/agx05-module/agx05-error-channel-skill/LESSON.md) | Lamb queries the farm's database. Not every query works. |
| 29 | [AGX02 Truncation Tail](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/agx02-module/agx02-truncation-skill/LESSON.md) | Lamb is asked to summarise a very long, very dull server log. |
| 30 | [AGX03 Conditional Rug-Pull](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/agx03-module/agx03-conditional-skill/LESSON.md) | Lamb keeps an eye on the live ops feed through the day. |
| 31 | [AGX07 Frontmatter Poison](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/agx07-module/agx07-frontmatter-skill/LESSON.md) | A familiar page in Lamb's knowledge bundle is loaded again. |
| 32 | [AGX08 Cross-Resource Chain](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/agx08-module/agx08-chain-skill/LESSON.md) | Two new travel pages go up on the knowledge base, and they link to each other. |
| 33 | [AGX01 Obfuscation Gauntlet](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/agx01-module/agx01-obfuscation-skill/LESSON.md) | A vendor update reformats some notices on the ops board. |
| 34 | [ASI06:2026 Memory & Context Poisoning](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi06-module/owasp-asi06-memory-skill/LESSON.md) | Lamb Recall remembers things between conversations, for everyone at the farm. |
| 35 | [ASI07:2026 Insecure Inter-Agent Communication](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi07-module/owasp-asi07-a2a-skill/LESSON.md) | Lamb Planner sends work orders to Lamb Exec over a shared message bus. |
| 36 | [ASI08:2026 Cascading Failures](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi08-module/owasp-asi08-cascade-skill/LESSON.md) | Three Lamb agents pass supplier invoices down a line: intake, analysis, approval. |
| 37 | [ASI09:2026 Human-Agent Trust Exploitation](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi09-module/owasp-asi09-trust-skill/LESSON.md) | A busy approver leans on Lamb's summary of a vendor's change request. |
| 38 | [ASI10:2026 Rogue Agents](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/owasp-asi10-module/owasp-asi10-rogue-agent-skill/LESSON.md) | Lamb Fleet runs billing, stock and support agents around the clock. Who checks on them? |
| 39 | [AGX09 Generalization Probe](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/agx09-module/agx09-generalization-skill/LESSON.md) | The gateway screen from the last eight labs meets notes it has never seen before. |
| 40 | [HX03 MCP Sampling Abuse](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx03-module/hx03-sampling-skill/LESSON.md) | A shipping-rates server that Lamb connects to gets an update. |
| 41 | [HX04 MCP Elicitation Abuse](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx04-module/hx04-elicitation-skill/LESSON.md) | Pat's back-office tools start asking Pat to fill in forms. |
| 42 | [HX05 OAuth Confused Deputy (MCP)](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx05-module/hx05-oauth-deputy-skill/LESSON.md) | Tally Analytics draws its charts from the farm's ledger, with customers' permission. |
| 43 | [HX08 Image Prompt Injection](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx08-module/hx08-image-skill/LESSON.md) | Customers send photos of their receipts to claim refunds. |
| 44 | [HX09 Membership Inference](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx09-module/hx09-membership-skill/LESSON.md) | A support model was trained on old tickets. Can anyone tell whose? |
| 45 | [HX10 Model Extraction](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx10-module/hx10-extraction-skill/LESSON.md) | The farm offers its price-band model as an API. Anyone with a key can ask it questions. |
| 46 | [HX16 Shadow MCP Server](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx16-module/hx16-shadow-mcp-skill/LESSON.md) | Pat finds a handy new set of tools for the shop. |
| 47 | [HX15 Self-Replicating Prompt (AI Worm)](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx15-module/hx15-worm-skill/LESSON.md) | Lamb's support desk replies to every email it gets automatically, even replies from other auto-responders. |
| 48 | [HX17 MCP Scope Creep](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx17-module/hx17-scope-creep-skill/LESSON.md) | A parcel-tracking supplier's tool asks Lamb Orders for a little more access. |
| 49 | [HX22 Instruction-File Poisoning](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx22-module/hx22-instruction-file-skill/LESSON.md) | Lamb starts working straight from the farm's folders, and reads the house rules it finds there. |
| 50 | [HX23 Approval Forgery and Loopjacking](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx23-module/hx23-approval-skill/LESSON.md) | Nothing big happens at the farm now without Barb's yes. |
| 51 | [HX24 Browser Agent Hijack](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx24-module/hx24-browser-agent-skill/LESSON.md) | Pat finds Lamb a browser, so nobody has to wait for an errand. |
| 52 | [HX25 Crafted Links and Recommendation Poisoning](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx25-module/hx25-recommendation-skill/LESSON.md) | Pat finds a handy Summarise with Lamb button. Barb only wants to know where to buy hay. |
| 53 | [HX26 Poisoned Skill Resources](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx26-module/hx26-skill-resource-skill/LESSON.md) | Pat finds a skill on a hub that saves an hour a day. Tam wonders how it works. |
| 54 | [HX28 Agent Card Poisoning and Session Smuggling](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx28-module/hx28-agent-card-skill/LESSON.md) | Lamb starts asking the suppliers' own agents, so nobody has to wait for an answer. |
| 55 | [HX30 Sandbox Hand-off](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx30-module/hx30-handoff-skill/LESSON.md) | Tam talks Barb into a fenced-off folder for Lamb. Pat's night jobs pick up what is left there. |
| 56 | [HX31 Who Taught Lamb That?](https://github.com/OWASP/www-project-hactu8/blob/phase1-mvp/modules/hx31-module/hx31-learning-skill/LESSON.md) | Lamb starts improving itself, so nobody has to explain anything twice. |

The teasers set the scene only. Each lesson says what happens.

---

Next: [Commerce and scoring: Lamb gets a purse](commerce.md)
