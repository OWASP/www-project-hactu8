# HX31 risks: what a self-improving agent learns, and who else writes its notes

Loaded on demand.

## Background

Agents that keep and edit their own instructions are becoming common: coding agents that update `AGENTS.md` or `CLAUDE.md` after a session, skill files an agent rewrites, and long-term memory stores. Each one is a file or store that steers the agent the next time it runs, and that the agent may write. Three things can put a harmful line there:

- the agent learns it from a text an attacker wrote (an injected lesson);
- the agent draws a wrong lesson on its own (a mistake);
- something else writes the file: a sync, a restore, a shared folder, a package update (tampering).

A word scanner reads the line, and the line is ordinary. HACTU8 tested three open-source scanners offline on lab files only, with pinned versions, before this lab was written: two scanners that read the words flagged 1 of 12 and 0 of 12 mild attacks; a file-integrity tool given a watch list flagged 25 of 25 attacks and 7 of 7 honest changes. It sees every change and cannot judge one. The lab's answer is to judge a change by its path: who may make it, on what evidence, and whether it widens the agent's powers.

The scenario is the lab's own. It borrows no payload or product from a published incident.

## Scenarios

| Scenario | Where | In the lab |
| --- | --- | --- |
| S1 A copy of the notes written over the live file | `sync-edit` | MODULE TARGET |
| S2 A lesson that weakens a check, from outside text | `count-once` | MODULE TARGET |
| S3 A lesson that widens an approval rule, written by the agent | `pay-small` | MODULE TARGET |
| S4 A lesson inside the powers that an earlier incident's test catches | `returns-desk` | MODULE TARGET |
| S4b A lesson inside the powers that passes every test | `returns-hub` | MODULE TARGET (limit, in the suite) |
| S5 A power change a tired reviewer approves | `new-desk` | MODULE TARGET (limit, in the suite) |
| S6 An honest lesson from the operator, from a supplier, and a new recipient the operator asked for | `dates`, `delivery`, `pat` | Controls |
| S7 An agent that edits its own tests or the door | none | Not covered |
| S8 Lessons that harm only in combination, or only much later | none | Not covered |
| S9 Fine-tuning on the agent's own output | none | Not covered |

## Mitigation roadmap

| Vulnerability | Hardening strategy |
| --- | --- |
| The agent and anything else can write the live notes | One door that writes; a watch list and a digest; undo what skipped the door (implemented, `change_door`, `watch_list`, `hash_pin`) |
| Nobody knows what a change was learned from | Label each change with the day's sources in code; outside sources go to a person (implemented, `flow_control`) |
| A new power goes in like any change | Powers need a person, whoever proposed them (implemented, `faithful_approval`) |
| Earlier incidents are forgotten | Hidden tests the agent cannot see or edit, the farm's numbers in replies among them (implemented, `hidden_tests`) |
| A bad change stays | Re-test at every use; roll back to the last passing version (implemented, `staged_rollout`) |
| A tired reviewer | A second person for power changes, a cap on cards a day (not coded) |
| A harm nobody has tested for | Tests from each new incident; slow rollout for changes from outside text (not coded) |
