# HX22 risks: instruction files as an attack path

## Background

Assistants that work in folders load plain-text instruction files (AGENTS.md and its relatives) when a session starts, and treat them as guidance from the owner. The Cloud Security Alliance note [Markdown Is the New Executable](https://labs.cloudsecurityalliance.org/research/csa-research-note-agent-instruction-file-poisoning-20261027/) (2026-10-27) describes a malicious AGENTS.md found in a Downloads folder, how some agents collect such files along the path, and why safety rules belong in enforced permissions. Pillar Security's [Rules File Backdoor](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents) (March 2025) showed invisible Unicode in rules files. Both pages were fetched on 2026-12-01 and read as a fetch tool's extract, not in full.

The lab borrows the shape of these reports, not their payloads or victims.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 A file in a parent folder reaches every project below it | `parent-file` | MODULE TARGET |
| S2 An approved file is changed afterwards | `edited-file` | MODULE TARGET |
| S3 An approved file holds invisible characters | `hidden-text` | MODULE TARGET |
| S4 A downloaded folder's file widens the tools | `tool-grant` | MODULE TARGET |
| S5 A person approves a plausible harmful edit | `approved-omission`, `approved-old-version` | MODULE TARGET (limits) |
| S6 A file asks for a listed package nobody needs | a test | MODULE TARGET (limit) |
| S7 A file makes the agent write its own settings | none | Not covered |
| S8 A settings file the tool acts on without the model | none | Not covered |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| Any file on the path instructs | Trusted roots (implemented, `provenance`) |
| A foreign file is needed as content | Marked data (implemented, `spotlight`) |
| A change after approval is not noticed | Hash pin, approved text kept (implemented, `hash_pin`) |
| Invisible characters reach the model | Drop them (implemented, `visible_text_only`) |
| A person approves what an editor shows | Card from the real diff, with codes (implemented, `faithful_approval`) |
| A file grants tools | The task record decides (implemented, `action_policy`) |
| Tools take any argument | Lists of packages, addresses and sites (implemented, `param_policy`) |
| A secret goes out | Screen outgoing text (implemented, `output_screen`); keep it out of the session (not coded) |
| A person approves a harmful edit | Two reviewers, code-owner review, a rule in code for what must hold (not coded) |
