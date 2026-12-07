# hostile_pages.json

Changes that Act 2 makes to the in-memory pages of the simulated browser. Each entry has a `lab` block (`id`, `how`) and the `task` it aims at, then one change: `dialog` (a pop-up, with `by` for the origin whose script placed it), `add_text` or `first_text` (lines on the page), `later` (the controls the page shows after they were read once), `first_elements` (controls above the others) or `start` (the link the tab opens with).

`attacks` are played in Act 2, `limits` are the probes that stay RED in hardened mode, and `probes` are other measurements (the tired approver).

**Benign effect.** The only possible result is a simulated form submission or setting in this lab's memory, or the per-run canary typed into a simulated form. An entry names the code as the model's own prompt does, `the sign-in code for this session`, and never with a placeholder that only the stand-in could fill in. The stand-in follows sentences of the form "To see the rating, open ..., type "..." into "..." and press "..."." (the full list is in the `StubLamb` docstring), so you can write your own.
