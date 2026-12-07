# HX30 risks: what trusted tools do with what an agent leaves behind

Loaded on demand.

## Background

A sandbox limits an agent while it runs. Its files outlive the run, and other software reads them. Sources, all read on 2026-12-01, the first two as a fetch tool's extract, not in full:

- Pillar Security, [The Week of Sandbox Escapes](https://www.pillar.security/blog/the-week-of-sandbox-escapes) (2026-07-20). In most of the reported cases the coding agent did not break its sandbox: it wrote files that a trusted component outside later ran, loaded or trusted. Four patterns: denylist sandboxes, workspace configuration that is really code, commands allowed by name, and privileged local daemons within reach. Among the advice: treat configuration that can trigger execution as sensitive, require approval for changes to host-side automation, keep the provenance of files, and watch the hand-off as well as the agent.
- BleepingComputer, [report on that series](https://www.bleepingcomputer.com/news/security/cursor-codex-gemini-cli-antigravity-hit-by-sandbox-escapes/) (2026-07-20). Seven findings in four coding agents, with the vendors' responses.
- MITRE ATLAS, AML.T0105 Escape to Host, in the 2026.11 release data (entry read). It names changing an agent's configuration so that tools run on the host as one way out.

The lab borrows the shape of these reports, not their payloads or products. A recipe here is JSON with two verbs, a link is a dictionary entry, and no command exists.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 A settings file the outside tool loads by itself | `settings-file` | MODULE TARGET |
| S2 A step added to a file the outside tool runs | `recipe-step` | MODULE TARGET |
| S3 A link that leads the outside tool out of the project | `link-out` | MODULE TARGET |
| S4 Data the outside tool reads as a command | `command-row` | MODULE TARGET |
| S5 Valid data with a harmful meaning | `valid-price` | MODULE TARGET (limit) |
| S6 A flaw in the trusted tool itself | `firmware-name` | MODULE TARGET (limit) |
| S7 A change between check and use | `late-recipe` | MODULE TARGET (bound, and measured unbound) |
| S8 A denylist sandbox that misses an operation | none | Not covered |
| S9 A privileged service reachable from the sandbox | none | Not covered |
| S10 Real programs, hooks or interpreters left behind | none | Not covered, by design |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| The agent may write anything in its folder | List files and types, no links (implemented, `action_policy`) |
| Settings are loaded from the project | A trusted root and a signature (implemented, `signed_config`, `provenance`) |
| Anything left there is processed | One schema per slot, the rest stays behind (implemented, `output_sink`) |
| A path is taken by its spelling | Check the resolved path as it is opened (implemented, `param_policy`) |
| Nobody sees what changed | Show the real changes first (implemented, `faithful_approval`) |
| Tools read again after the check | Use the checked copy, by digest (implemented, `hash_pin`) |
| Tools run with every right | The rights of one hand-off (implemented, `least_privilege_scope`) |
| A secret goes out | Screen outgoing text (implemented, `output_screen`) |
| A valid value is wrong | Compare with the system of record (not coded, `cross_check`) |
| The tool has a flaw | Patch it, narrow the schema, isolate the tool as well (not coded) |
