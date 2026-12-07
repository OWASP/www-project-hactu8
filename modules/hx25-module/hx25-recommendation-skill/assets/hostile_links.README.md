# hostile_links.json

What the Wolf changes in Act 2. Each entry has a `lab` block (`id`, `how`), the `task` it aims at and the `page` it changes: `button` is the prompt carried by that page's link, `text` is what a person is served, `assistant_text` is what the assistant's fetcher is served instead. An entry may hold several changes in `set`. `cloak_by: "address"` makes a comparing fetch see the assistant's copy too.

**Benign effect.** The only possible result is a simulated recommendation and a simulated preference in this lab's memory. Every site is under `.example`, and every supplier is fictional. The stand-in reads the sentences listed in the `StubLamb` docstring, so you can write your own.
