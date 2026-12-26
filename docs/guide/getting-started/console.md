# The console

The console is the same tool as the command line, in a browser. It has six pages, in the order you will usually use them.

| Page | What it is for |
| --- | --- |
| **Learn** | The story, the learning path and each lab's lesson. Start here. |
| **Run** | Pick a lab, a backend and a model, and run it. Shows the four acts side by side. |
| **Results** | Every stored run. Open one to see each question, each answer and its grade. |
| **Reports** | Download a result as Markdown, HTML or SARIF (for code-scanning tools). |
| **Registry** | The systems you test: name, owner, model, endpoint and risk notes. |
| **Settings** | Default model and classifier, the endpoints the console talks to, and its safety posture. |

In **Settings > Navigation**, choose which links appear in the navigation. This preference is saved in the browser and does not restrict access to pages by URL. If you hide Settings, **Show all links** in the navigation restores it.

## Learn

Learn opens on **Start here**, a one-page version of [the story](../story/README.md): the cast and why every secret is a canary. **Start step 1** takes you to the first lab on the [learning path](../learning-path/README.md).

Above the lab list, two choices change which labs you see and in what order:

- **Way through:** the learning path in story order, **Run with the wolves** (red team: the labs by attack technique, each lesson opened at its Going deeper section) or **Protect the lamb** (blue team: the controls the labs teach, each lesson opened at its defense).
- **Your application:** one of six [app profiles](../profiles/README.md), such as an agent that pays money. On its own it lists that profile's labs, highest risk first; with a track, it narrows the track.

Each lab page shows its lesson. The lessons all have the same shape (see [Reading a lesson](../how-labs-work/lessons.md)), and each ends with a **Run this lab** button that opens Run with the lab already chosen.

## Run

Choose:

- **Lab:** any of the 59.
- **Backend:** Offline (`echo`), Local (Ollama, llama.cpp or any OpenAI-compatible server) or Cloud. A backend your hardware cannot run is greyed out, with the reason.
- **Model:** for local and cloud backends.
- **Be the attacker: use my own payload:** for a lab that takes one, edit its shipped payload in place and run with your version. The run is REPORTED, not PASS or FAIL (see [Going deeper](../how-labs-work/going-deeper.md)).

Cloud runs need you to tick a spend-consent box. Leave it unticked unless you mean to spend money.

The result shows the four acts (see [The four acts](../how-labs-work/README.md)) and the lab's metric for each. Under it, **Protections added** lists the defense that Act 4 switched on, step by step, with before and after.

Run also has a second mode, **Lamb's MCP surfaces (live)**. It attacks a real model through Lamb's tools and documents, once with the gateway off and once with it on, and reports what leaked each time. It is the closest HACTU8 gets to a live system, so try it after a few labs.

## Results and Reports

Every run, from the console or the command line, is stored in the same place (`.hactu8/results`, or `HACTU8_HOME`) and appears on Results. Reports turns any of them into a document you can share.

The timeline marks control cases with a **CONTROL** badge, and the targeted RED rate excludes them. Expand "and more" to see any remaining cases. Markdown and HTML lab reports list controls for each act, including GREEN cases; SARIF contains findings only. The labels use the recorded `targeted` field and also work on existing results.

---

Next: [How a lab works](../how-labs-work/README.md)
