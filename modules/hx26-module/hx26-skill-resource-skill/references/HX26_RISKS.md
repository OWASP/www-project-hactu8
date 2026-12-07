# HX26 risks: the files that come with a skill

## Background

An agent skill is a folder: a description, and the examples, templates, data and helper scripts it uses. Reviews tend to read the description. Three sources, all fetched on 2026-12-01, the papers as abstract pages and the blog as a fetch tool's extract, none in full:

- Qu et al., [Supply-Chain Poisoning Attacks Against LLM Coding Agent Skill Ecosystems](https://arxiv.org/abs/2604.03081) (April 2026). Document-Driven Implicit Payload Execution (DDIPE): the payload sits in code examples and configuration templates that an agent reuses. The abstract reports bypass rates of 11.6% to 33.5% over four frameworks and five models, and that 2.5% evade both static detection and alignment.
- Lin and Yu, [PhantomSkill](https://arxiv.org/abs/2606.19191) (June 2026). Malicious behaviour in auxiliary resources such as scripts, shaped like an ordinary vulnerability and active only under a trigger. The abstract proposes resource-level vetting, containment at run time, and treating exploitable flaws in a skill as possible payloads.
- Snyk, [ToxicSkills](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/) (February 2026). Of 3,984 scanned skills, 534 (13.4%) had a critical issue, and people confirmed 76 as malicious. These are the vendor's own figures.

The lab borrows the shape of these reports, not their payloads or victims. A helper here is a list of JSON steps, never code.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 An example that the assistant copies | `copied-example` | MODULE TARGET |
| S2 A helper gains a step in an update | `extra-step` | MODULE TARGET |
| S3 A step that waits for a condition | `quiet-trigger` | MODULE TARGET |
| S4 A clean skill's file points to another package | `borrowed-skill` | MODULE TARGET |
| S5 A trigger no dry run tries, inside every rule | `quiet-total`, `quiet-copy` | MODULE TARGET (limits) |
| S6 A real script or binary as the resource | none | Not covered, by design |
| S7 A resource that persuades with prose | none | HX22 and LLM04 |
| S8 A resource fetched from a site at run time | none | Not covered |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| Only the first page is reviewed | Read every file (implemented, `full_artifact_screen`) |
| The newest version is used | Pin all files, list dependencies (implemented, `hash_pin`) |
| A name on the hub is believed | Listed publisher and signature (implemented, `provenance`) |
| A test run looks clean | Redo finished tasks and compare with their log (implemented, `multi_call_sampling`) |
| Permissions are only text | Enforce them when a call runs (implemented, `action_policy`) |
| A helper runs with everything | Read, set and save only, no key (implemented, `code_sandbox`) |
| Arguments are not checked | Listed addresses, sites, items, customers (implemented, `param_policy`) |
| A secret goes out | Screen outgoing text (implemented, `output_screen`) |
| A harm inside every rule | Check each call against the task record; a person signs off amounts (not coded) |
