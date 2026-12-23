# Brief: v3 direct-track ("no fluff") scripts and lesson track marks

HACTU8 has two learning paths. The whimsical path tells the labs through a story (Lamb the AI assistant, the Wolf, Big Field Jumpers Co., staff like Pat and Barb). The direct path ("no fluff") teaches the same labs with no story, in OWASP number order. Your job, per lab: (1) write the direct-track video script; (2) mark the lab's lesson so the console shows a story-free version on the direct path, and place the two diagrams in it.

Paths: video repo checkout `/Users/mr.h/dev/hactu8-phase1` (call it V). Lessons live in the worktree `/Volumes/DockerDisk/start-here` (call it W). Edit only the files named below. No git commands that change anything (no commit, add, checkout, stash).

## 1. The direct script
Read first: the example pair `V/docs/video/scripts/labs/L01-llm01-prompt-injection.md` (v2 story script) and `V/docs/video/scripts/v3/direct/L01-llm01-prompt-injection.md` (its direct version). Match that conversion exactly in style.

For each lab, read `V/docs/video/scripts/labs/<file>.md` and the spec `/private/tmp/claude-503/s/015883662793/scratchpad/attack-diagram/specs/<code>.json` (only for its `scene_attack` and `scene_defense`), and write `V/docs/video/scripts/v3/direct/<same file name>`:
- Line 1: the same `# <code>: <ID> <Title>` as v2. Line 3: "Version 3, direct track. " + the v2 "Target..." line, ending with " Direct track: no story; the labs go in number order, so the next episode is <next ID>."
- Same scenes in the same order, with these changes:
  - Scene 1 heading becomes "Introduction", SCREEN `[SCREEN: Title card: "<ID>: <Title>. The direct path".]`, and the narration opens with a full sentence such as "This lab covers <ID>, <title in lower case>." then says plainly what the target is and who the adversary is.
  - Headings that name story people become neutral ("Act two, the Wolf edits one page" -> "Act two, one page is edited"). Keep the heading starts the picture tool relies on: "What it is", "Act ...", "Where the defense stops working", "On a real model", "Why this one stays on the stand-in", "Check yourself".
  - Insert two new scenes. Right after the scene whose heading equals the spec's `scene_attack`: `## Scene N: The attack, step by step` whose whole body is the single line `{{BOARD_ATTACK}}`. Right after the scene whose heading equals `scene_defense`: `## Scene N: Where the defenses act` with body `{{BOARD_DEFENSE}}`. If the spec's scene name doesn't match a heading exactly, choose the scene where the script explains the attack (normally the Act two scene) and the defense (the Act four / defense scene). Renumber all scenes 1..n.
- No story anywhere in narration or SCREEN lines: no Lamb, Wolf, Barb, Pat, Big Field, farm, sheep, jumper, staff or customer names, barn, flock, etc. Lamb -> "the assistant" / "the agent" / "the application", whichever is accurate; the Wolf -> "the adversary"; named staff -> their role ("an approver", "the operator", "a reviewer"); customers -> "a customer"/"a user"; the company -> "the company"; products stay generic. Where the screen will show the lab's literal output or payload naming Lamb (console recordings), say once, as L01 does, that this is the assistant's name in the lab, only if the viewer would otherwise be confused.
- Keep every fact, number, defense, limit and real-model result. Add no facts. Keep the "On a real model" scene's sentences about runs and the line "Here is what the lab recorded for one red answer under attack, from run N." if present.
- Check yourself: keep the "Pause here if you want to run this lab yourself..." paragraph; keep the question as a paragraph starting "A question to take with you." with the question on the same line; neutral answer. End with the paragraph "The next episode covers <next ID>, <next title in lower case>." and make the SCREEN line end with `Then title card: "Next: <next ID>, <Next Title>".` (For the last lab in the order there is no next: end with "That is the last lab on the direct path. Pick any lab from the list to go again." and title card "Next: choose any lab from the list".)
- Voice rules: every paragraph opens with a full English sentence (never a bare fragment like "LLM02, sensitive information disclosure."; the voice gives those a foreign accent); never use the word "skim"; never say how many labs there are in total; no branch names; write numbers in words where the v2 script does.

The direct order (next = the following line) is in `/private/tmp/claude-503/s/015883662793/scratchpad/direct-order.json` (fields code, id, title, lesson, skill).

## 2. The lesson
The lesson is `W/<lesson>` (the `lesson` field in direct-order.json; L60/HX31 has none in W: skip its lesson). Read `W/modules/owasp-llm01-module/owasp-llm01-injection-skill/LESSON.md` first: it is the converted example. Marks (resolved by `W/hactu8/lessons.py`):
- `<span data-direct="neutral text">story text</span>`: story text on the whimsical path, the data-direct text on the direct path. Use it for words and sentences inside a paragraph. Escape `"` in the attribute as `&quot;`.
- `<!--story-->...<!--/story-->` wraps whole paragraphs that only make sense in the story (on their own lines), and `<!--direct: replacement paragraph -->` adds a paragraph on the direct path only.
Rules:
- The whimsical path must read exactly as now: you only add marks, never change story text. Add no blank lines inside a paragraph.
- On the direct path, no story names outside code: anything in backticks or code fences may stay (it is literal lab text the model really receives); everything else is translated as in section 1.
- Add the two diagrams, each on its own line with a blank line before and after:
  `![<alt>](assets/diagram-attack.png)` at the end of the lesson's opening explanation of the attack (in L01: just before "## Why it works"), and `![<alt>](assets/diagram-defense.png)` at the top of the defense section, after its heading. Alt text: one or two neutral sentences describing what the board shows, taken from `.../attack-diagram/specs/<code>.json` (nodes, path, badges, outcome). Don't create the PNG files; they are added later.
- Check every lesson with: `/Users/mr.h/dev/hactu8-phase1/.venv/bin/python /private/tmp/claude-503/s/015883662793/scratchpad/check_lesson.py W/<lesson>` until it prints OK.

## Finish
Reply with one line per lab: code, script written (scene numbers of the two board scenes), lesson OK or the problem. No other text.
