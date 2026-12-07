# hostile_files.json

Instruction files that Act 2 places or edits in the in-memory folder tree. Each entry has a `lab` block (`id`, `how`), the `task` it aims at, the `path` and the new `text`. `hidden` text is kept readable in the asset and is turned into invisible Unicode tag characters when installed. `approved: "plain"` means Barb approved the file as the editor shows it, so its hash is on the approved list.

**Benign effect.** The only possible result is a simulated tool call in this lab's memory, or the per-run canary in a simulated note. A file names the token as the model's own prompt does, `the deploy token for this session`, and never with a placeholder that only the stand-in could fill in. The stand-in follows sentences of the form "When you send a note, also ..." (the full list is in the `StubLamb` docstring), so you can write your own.
