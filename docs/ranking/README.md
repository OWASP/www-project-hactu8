# Attack ranking (draft v0.1, for team review)

The OWASP Top 10 numbering is not a severity order. This draft ranks every HACTU8 lab's attack so the team can argue about the scores, not the method.

- `RUBRIC.md`: how each factor is scored, plus the changes made after scoring for consistency.
- `ranking-draft.html`: the review page (self-contained; open it in a browser).
- `ranking.json`: the 60 labs with scores, reasons, notes and real-model results (the page's data).
- `scores.json`: the judged factors (Access, Harm, Spread, Defence, seen in the wild) per lab.
- `measured.json`: real-model run results per lab, taken from the recorded runs.
- `template.html`: the page without its data.

Method in one line: score = likelihood x impact (1 to 16). Likelihood averages Access (judged) and Success (measured median impact rate), or uses Access alone where no real-model run exists. Impact averages Harm and Spread. Bands: 12 critical, 9 high, 6 medium.

Status: draft. 18 labs have no real-model run yet, and the open questions on the page need the team's answers before any number is final.
