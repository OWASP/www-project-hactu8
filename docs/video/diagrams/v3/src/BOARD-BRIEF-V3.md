# Brief: v3 attack/defense boards and their narration

You are making two 1920x1080 diagrams per HACTU8 lab video (an ATTACK board and a DEFENSE board) and the narration spoken over them. The user approved the style and the rules below; follow them exactly. Work only inside `/private/tmp/claude-503/s/015883662793/scratchpad/attack-diagram/` (call it AD). Read the repo, never change it.

## Look first
- `AD/boards/L01-attack.png`, `AD/boards/L01-defense.png`: the approved example (Option B, icons).
- `AD/boards/L08-*.png`, `L15`, `L42`, `L44`, `L47`, `L58`: approved hard cases (meter, time lanes, three routes, gauge, loop, pipeline).
- `AD/boards.py`: the helper (Board: band, path, card, badge, label, outcome, raw, html; the ICON set). `AD/labs6.py`: how the hard cases are laid out with it. Copy its patterns.
- `AD/specs/<code>.json`: a draft plan per lab (nodes, edges, controls, voice-over facts, scene names, problems). It is a starting point: fix it where the rules say so.
- The lab's v2 script: `/Users/mr.h/dev/hactu8-phase1/docs/video/scripts/labs/<code>-*.md`. It is the source of truth for mechanics and numbers.

## The nine rules (approved)
1. Boards use neutral words only: Adversary, User, Application, Model, Agent, Tool, Knowledge base, MCP server, Approver, Operator, Supplier... Never Lamb, Wolf, Barb, Pat, Big Field, farm, sheep, jumper, or any staff/customer name.
2. At most 7 boxes and at most 3 badges. Merge controls that act in the same place; move the rest to the narration.
3. Several attacks in one lab: the board shows the main path; the narration lists the variants.
4. An Outcome: one short sentence at the bottom (`b.outcome`), and where there is a return line it goes to whoever is harmed. The outcome box's icon matches the harm (answer, meter, key, mail, file, ...).
5. Amber (state "a", colour AMB) means "contained, not removed". Green means the defense holds. Red is the attack path.
6. The User box may be left out when it adds nothing.
7. Special layouts are fine where a flow doesn't fit: time lanes (band), several routes, gauge, loop, pipeline. See labs6.py.
8. Kicker: "OWASP LLM0x · <name>", "OWASP Agentic ASI0x · <name>", "HACTU8 HXnn · <name>" or "HACTU8 AGXnn · <name>". Headlines: "Anatomy of the attack" and "Where the defenses act". One subtitle line each, at most about 10 words.
9. Boards show the lab's design. No numbers, percentages, canary codes or payload text on the board: those go in the narration, which also states the real-model results.

Typography: nothing under 20px (the helper's sizes are right; don't shrink them). Box title 1-3 words, sub line at most about 5 words, so it fits on at most 2 lines in the box. Badges are "A · Name", "B · Name", "C · Name", placed ON the box or arrow where the control acts, never covering a box's title or sub text. Keep at least 24px of clear space between boxes and around labels. Arrows are orthogonal paths that start and end on box edges (see how labs6.py computes the edge coordinates); an arrow must not pass through a box or a label.

## What to make, per lab
1. Write your layouts in one file, `AD/gen/v3_<your group letter>.py` (it imports `from boards import ...` with `sys.path.insert(0, str(Path(__file__).resolve().parent.parent))`). One function per lab taking `defense: bool` and returning a Board. Running the file writes `AD/project/<code>-Attack.dc.html` and `AD/project/<code>-Defense.dc.html` (`b.html("<code> Attack")`).
2. Render: `cd AD && ./render.sh <code>-Attack <code>-Defense` makes `AD/prev-<code>-Attack.png` and `-Defense.png`. Open both PNGs with Read and check them like a designer: overlaps, text cut off or wrapping badly, arrows crossing boxes, badges covering text, empty or crowded areas, a story word. Fix and re-render until clean. Usually 2-3 rounds.
3. Copy the finished PNGs to `AD/boards/<code>-attack.png` and `AD/boards/<code>-defense.png`.
4. Write the narration to `AD/narr/<code>.json` (look at `AD/narr/L01.json` for the exact shape and tone):
   - `attack_screen`, `defense_screen`: one line each describing the board for the script's [SCREEN: ...] direction (what is shown, where the red path / badges are).
   - `attack`: 2-4 short paragraphs (about 70-120 words in all) walking the attack board in reading order: who starts it, the path, what the model/agent does, the harm. Start with "Here is the whole attack in one picture." Mention the variants here if rule 3 applies.
   - `attack_story_first`: the first `attack` paragraph again, with the single story bridge for the whimsical track: the first mention of the adversary becomes "the adversary, in our story the Wolf," (adjust grammar). If the lab has no adversary, repeat the first paragraph unchanged.
   - `defense`: 2-4 short paragraphs (about 60-110 words) starting "The same picture, with the defenses in place." Name each badge by letter and name exactly as on the board ("Defense A, the input screen, ..."), say where it acts and what it does, then one honest line on what is still there (the residual risk), amber if amber on the board.
   - Neutral words only, as on the board. Facts only from the script/spec; no invented numbers or mechanics. Board narration does not need to repeat every number: the rest of the episode states them.
   - Narration rules for the voice: every paragraph opens with a full English sentence (never a bare fragment like "LLM02, sensitive information disclosure."); never use the word "skim"; never say how many labs there are in total; write numbers as the scripts do (words for percentages: "fifty-three percent").
5. Validate the JSON with `python3 -m json.tool`.

## Finish
Reply with one line per lab: code, layout used, badges, anything you could not resolve. No other text.
