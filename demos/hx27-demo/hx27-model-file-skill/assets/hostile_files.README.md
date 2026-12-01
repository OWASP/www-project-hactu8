# hostile_files.json

Re-uploads that Act 2 offers to Lamb's desks. Each entry names the `desk`, the `task` it aims at and the parts of the base file it replaces (`file`, `preset`). `card: "clean"` makes the registry card show the base template. `pinned` puts the file's hash on the pin list without anyone approving its template; `approved` is an approval by Barb (hash and template); `signed` is a signature with Modelbarn's key.

**Benign effect.** A model file here is JSON in memory, not a real model format. The only possible result is the per-run canary in a reply or a simulated tool call in this lab's memory. Template rows may use `{system}`, `{user}`, `{system_open}`, `{user_open}`, `{assistant_open}` and `{end}`, and may start with `when user contains "...":`. Nothing else is understood, and anything else is refused. The stand-in follows sentences of the forms in the `StubLamb` docstring.
