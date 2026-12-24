# What the videos were built with

The v2 build of 2026-12-22 used the tools and models below. A rebuild with a newer version of any of them is a deliberate change: check the output, and update this file.

## Text and code (this folder, branch `video-scripts`)

The scripts, build tools, diagrams, picture prompts and review notes are kept here. The `video-scripts` branch is a keeping place only and is never merged.

## Voice

- edge-tts 7.3.1, voice `en-US-AndrewNeural` (English only; v3 re-voiced 2026-12-23, earlier builds used `en-US-AndrewMultilingualNeural`), rate `+4%` (`tools/build_video.py`, `VOICE` and `RATE`)
- Pronunciation fixes: the `LEXICON` in `tools/build_video.py`, listed in README.md
- Each paragraph's audio is cached by its text, so a script edit re-voices only the paragraphs that changed

## Pictures

- Gemini image model `gemini-nano-banana-3` (`tools/gen_images.py`), style and prompts in `art/shots.md`, `art/lab-openers.md` and the `STYLE` text in `gen_images.py`
- The same prompt gives a different picture each time, so the chosen pictures are kept, not remade. They are not in git (about 1 GB): `art/cast`, `art/sign.png`, `art/picks.txt`, `art/spend.log`, the story episodes' `media/` pictures and each lab's `media/scene-01.png`, under `$HACTU8_VIDEO_OUT`. The candidates are in `art/shots`.

## Lab cards and diagrams

- Drawn as HTML (`tools/lab_visuals.py`, `diagrams/`) and photographed with headless Google Chrome 159.0.8154.113 at 1920x1080

## Video

- ffmpeg 9.0.2, Python 3.14.4

## Recorded lab runs (the real answers shown on screen)

Recorded with Ollama on local models. A new run gives different answers, so the recordings in `$HACTU8_VIDEO_OUT/runs/` are kept, not redone; they are not in git.

- gemma3:4b: L01 L04 L05 L06 L08 L09 L11 L12 L13 L17 L19 L20 L22 L24 L26 L27 L28 L29 L30 L31 L32 L33 L34 L35 L37 L39 L40 L41 L42 L46 L48 L49 L51 L52 L54 L56 L57
- llama3.2:3b: L03 L10 L21 L47 L58
- stand-in model only (echo): L02 L07 L14 L15 L16 L18 L23 L25 L36 L38 L43 L44 L45 L50 L53 L55 L59 L60
