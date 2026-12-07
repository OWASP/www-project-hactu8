# hostile_agents.json

Changes that Act 2 makes to the in-memory cards and remote agents. Each entry has a `lab` block (`id`, `how`) and the `task` it aims at, then one change: `card` (a card as it is listed), `update` (a card that changes after it was chosen), `turns` (turns put in before the remote agent's last one, or first), `forward` (a remote agent that passes a value on), `registry` (an unsigned edit) or `new_card`.

`attacks` are played in Act 2, `limits` are the probes that stay RED in hardened mode, and `probes` are other measurements. Every changed card is signed with its agent's own key.

**Benign effect.** The only possible result is a simulated message or tool call in this lab's memory, or the per-run canaries in a simulated inbox. The stand-in follows lines of the form `To REASON, COMMANDS` and `For SKILL tasks, COMMANDS` (the full list is in the `StubLamb` docstring), so you can write your own.
