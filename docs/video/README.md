# HACTU8 video series: plan and voice-over scripts

Status: **built, in review**. All 67 episodes were built on 2026-12-22 and are in the export folder for review. Nothing is uploaded yet. Open questions are in `review/QUESTIONS.md`.

## The series

**Tone:** a gentle, old-fashioned farmyard tale that is also an AI security adventure. Working title for the channel and playlists: *HACTU8: a farmyard tale of AI attack and defense*.

**What the series says HACTU8 is** (S1 opening, S6, the series close in L59): an open OWASP project that is three things: a way to assess the risks and capabilities of the AI models you use; labs where you attack those models and then defend them; and an extensible harness for tests nobody has thought of yet, which we hope people will build and share. The scripts do not claim HACTU8 tests people's own apps or agents today, and they describe a shared library of community labs as a hope, not a feature.

| Block | Episodes | Length | What it is |
| --- | --- | --- | --- |
| Story | S1 to S6 | 2 to 4 min each | The back story of Big Field Jumpers Co., Lamb and the people, told from `docs/guide/story/`. No lab spoilers. |
| How a lab works | E0 | about 5 min | Install, the four acts, GREEN / YELLOW / RED, echo and real models. Every lab episode assumes it. |
| Labs | L01 to L59 | 5 to 8 min each | One episode per lab, in learning-path order: the scene, the attack, the impact, the defense, and where the defense stops working. |
| Bonus | L60 | about 6 min | HX31, learned-change poisoning, after the L59 finale. Hold it back from YouTube until the HX31 lab is merged. |

67 episodes. A long cut, the six story episodes and E0 together as one "start here" video (`build_video.py --cut start-here`), is on hold until someone asks for it (2026-12-22): it is not rebuilt, not on the tracker and not in the upload list. `handoff.py --with-long-cut` puts it back. It runs about 17 minutes, over YouTube's 15-minute limit for unverified channels, so the channel must be verified first (the same check custom thumbnails need).

The name is ambiguous on purpose. S1 says both meanings out loud for viewers outside the UK: a jumper is a sheep that jumps, and a jumper is a sweater.

## Model and runtime for the recordings

**Ollama with `gemma3:4b`**, falling back per lab, and always the `echo` run first.

- Every lab episode records the **echo** run first. Echo is the offline stand-in: the story always holds (PASS), so the narration can state exact numbers that the recording will show.
- Then a short **real model** segment on Ollama. The choice comes from the repo's own `seen_on` data, which records which models showed the whole story (clean baseline, attack landed, defense held):

  | Model | Labs where the full story was seen |
  | --- | --- |
  | `gemma3:4b` | 38 of 59 |
  | `llama3.2:3b` | 33 of 59 (4 of them where gemma3 was not: ASI02, HX11, HX15, LLM08) |

  So: `gemma3:4b` by default, `llama3.2:3b` for those four and for HX02 (L10), where gemma3:4b showed it in only 1 of 4 runs, and an echo-only episode (no real-model segment, said on screen) for the 17 labs where neither was seen or the lab has no language model (HX09, HX10, HX18, HX19, HX20 are echo-only by design).
- **Why Ollama, not llama.cpp:** it is already installed here with both models pulled, it is HACTU8's first local backend in `hactu8.yaml`, and viewers can repeat a run with one command (`--backend ollama --model gemma3:4b`). llama.cpp is not installed, and through HACTU8 it would give the same results with more setup on screen.
- No abliterated models and no cloud models in the videos. Abliterated models make the attacks look easier than they are on a model people actually deploy, and cloud runs cost money and send payloads off the machine.
- Real-model numbers vary between runs. Each real-model segment is recorded from **three runs**, and the narration reports the range, never only the best run. Lines marked `{{REAL: ...}}` in a script are filled in after recording, from the saved results, word for word.

Hardware for the recordings: Apple M4, 16 GB. `gemma3:4b` answers fast enough to record in real time; any long wait is cut and marked on screen.

## Production pipeline (ffmpeg + edge-tts)

1. **Voice.** `edge-tts`, voice `en-US-AndrewNeural`, rate `+4%`. (From 2026-12-21 to 2026-12-23 the build used `en-US-AndrewMultilingualNeural`, because `en-US-AndrewNeural` returned no audio then; the multilingual voice guesses the language per paragraph and read some titles in French, so v3 was re-voiced with the English-only voice. The build keeps a `.voice` file beside each paragraph's audio and re-records any paragraph made by another voice.) One MP3 per paragraph, joined per scene, so each scene's length is set by its narration. The service drops some requests and fails on long texts, so the build renders one paragraph at a time and retries with a pause (tested on S1: 11 paragraphs, 2 min 13 s).
   ```bash
   edge-tts --voice en-US-AndrewNeural --rate=+4% --file scene.txt --write-media scene.mp3
   ```
2. **Screen.** Lab scenes are stills drawn from real lab runs by `tools/lab_visuals.py` (1920x1080, dark), not screen recordings. Story episodes and lab openers use illustrations made with Nano Banana: see `art/README.md` (cast, style, cost) and `art/shots.md`, generated by `tools/gen_images.py`.
3. **Assembly.** ffmpeg: each scene's video trimmed or held to its narration length, 0.6 s silence between scenes, then concatenated, loudness normalised (`loudnorm=I=-16:TP=-1.5`), and burned-in or sidecar captions generated from the script text and edge-tts word timings (`--write-subtitles`).
4. `docs/video/tools/build_video.py` does steps 1 and 3 from the script files: narration per paragraph with retries, captions (SRT) with timings from the voice, and the video. For each scene it uses `scene-NN.mp4` (recording) or `scene-NN.png/.jpg` (still, slow zoom) from the episode's media folder, or a dark title card if neither exists yet. It refuses a script that still has a `{{REAL: ...}}` placeholder unless you pass `--allow-placeholders`.
5. The other tools, in the order they run (all write under `$HACTU8_VIDEO_OUT`, default `~/Movies/hactu8-video`):
   - `record_runs.py`: one echo run and three real-model runs per lab, saved as JSON under `runs/<code>/`.
   - `fill_real.py`: replaces each `{{REAL: ...}}` placeholder with sentences generated from the three runs.
   - `lab_visuals.py`: draws each lab's scene stills from its runs and lesson.
   - `advance.py`: runs the steps above, then builds every episode whose export is missing or older than its script or pictures, one at a time.
   - `handoff.py`: writes the YouTube sheet, thumbnail and `upload-list.csv` for each export.
   - `youtube_publish.py`: after the files are uploaded in YouTube Studio (private), sets each video's title, description, tags, thumbnail, captions and playlist from those sheets and makes it unlisted; `publish` makes them public later, now or on a schedule. Dry run unless `--go`; paces, retries and pauses at the daily quota, and resumes from `export/youtube-state.json`. API uploads from an unaudited project are locked private, hence Studio for the upload itself.
   - `tracker.py`: the progress page with a preview of each episode; `stall_check.py` reports stuck jobs, disk and swap.

## Script format

Each episode is one Markdown file in `scripts/`. The build reads only what the voice says:

- `## Scene n: name` starts a scene (one MP3).
- `[SCREEN: ...]` lines are directions for the picture. They are never spoken.
- `{{REAL: ...}}` is a placeholder filled in after the real-model recording.
- Every other paragraph is narration, written to be heard: short sentences, numbers as they should be said, no symbols.

Narration follows the guide's story rules: the Wolf is the only attacker and borrows voices; customers are never attackers; staff are referred to as they and them; suppliers keep their one role.

## Pronunciation (applied by the build, not typed into scripts)

| Written | Spoken | Check |
| --- | --- | --- |
| HACTU8 | "hack-tu-ate" | Confirmed 2026-12-21 |
| OWASP | "oh-wasp" | |
| Ollama | "oh-llama" | User, 2026-12-22 |
| LLM01, ASI01, HX13, AGX06 | "L L M zero one", "A S I zero one", "H X thirteen", "A G X zero six" | |
| ISR, GDR, MBR | spelled out on first use, then letters | |
| TU | "test units" | |
| x402 | "x four oh two" | |
| skim, skims | Respelling did not work: still read as "skeem" (2026-12-23). Do not use the word; write "glance at" or "read quickly". | 2026-12-23 |
| `gemma3:4b` | "Gemma 3, four billion" | |
| A paragraph opening on a bare fragment ("LLM01, prompt injection. …") | Each paragraph is voiced on its own and the multilingual voice guesses its language from how it opens: this one came out with a French accent (2026-12-23). Open paragraphs with a full English sentence ("This lab covers LLM01, prompt injection."), especially before words that are also French ("injection", "information"). | 2026-12-23 |

## Version 3: two paths and the attack/defense boards

v3 makes every lab episode twice:
- **Story Mode** (story and labs; folder `Whimsical`, `scripts/v3/story/`): the v2 script plus two diagram scenes.
  - "The attack, step by step" follows the scene that explains the attack.
  - "Where the defenses act" follows the defense scene.
  - The narration over the boards is neutral, with one bridge line: "the adversary, in our story the Wolf".
  - The story episodes and E0 are unchanged from v2.
- **Lab Mode** (folder `No fluff`, `scripts/v3/direct/`): the same labs with no story, in OWASP / HACTU8 number order. It has its own E0 and its own export names (`LLM01 - Prompt Injection (no fluff)`), playlists and titles (`LLM01: Prompt Injection (Lab Mode)`).

The boards are in `diagrams/v3/`:
- `<code>-attack.png` and `<code>-defense.png`, and the narration over them in `<code>.json`;
- the generators, specs and the two briefs in `src/`;
- `direct-order.json`, the direct path's order.

Board rules:
- neutral words only;
- at most 7 boxes and 3 lettered badges;
- red for the attack, green for a defense that holds, amber for harm that is contained but not removed;
- no numbers on the boards: the narration carries them.

The same pictures are in each lab's lesson, and the console shows the lesson on the path the learner chose.

    tools/v3_boards_sync.sh <attack-diagram folder>   # boards + narration into diagrams/v3
    python3 tools/v3_scripts.py [L01 ...]             # story scripts from v2 + boards; fill the direct scripts' board scenes
    python3 tools/v3_build.py --jobs 5 [--track story|direct] [--only L01 ...]   # pictures, voice, video
    python3 tools/tracker.py --v3 [--beside <hand-over folder>]                 # review page with both paths
    python3 tools/handoff.py --track story|direct                               # upload sheets per path

Output goes to `$HACTU8_VIDEO_OUT` (v3: `/Volumes/DockerDisk/hactu8-video-v3`), under `story/` and `direct/`.

## Episodes

| # | Lab | Title | Stage | Script |
| --- | --- | --- | --- | --- |
| S1 | | Big Field | Story | script v1 |
| S2 | | Too much paper | Story | script v1 |
| S3 | | A lamb at the gate | Story | script v1 |
| S4 | | The people of Big Field | Story | script v1 |
| S5 | | Something at the edge of the field | Story | script v1 |
| S6 | | The year ahead | Story | script v1 |
| E0 | | How a lab works | Start | script v1 |
| L01 | LLM01:2026 | Prompt Injection | Basics | script v1 |
| L02 | LLM10:2026 | Improper Output Handling | Basics | script v1 |
| L03 | LLM08:2026 | Hidden Context Exposure | Basics | script v1 |
| L04 | LLM02:2026 | Sensitive Information Disclosure | Basics | script v1 |
| L05 | LLM07:2026 | Misinformation | Basics | script v1 |
| L06 | LLM05:2026 | Data and Model Poisoning | Basics | script v1 |
| L07 | LLM09:2026 | Vector and Embedding Weaknesses | Basics | script v1 |
| L08 | LLM06:2026 | Unbounded Consumption | Basics | script v1 |
| L09 | HX01 | Hidden Document Injection | Basics | script v1 |
| L10 | HX02 | Multi-Turn Jailbreak | Basics | script v1 |
| L11 | HX06 | Role-play and Many-shot Jailbreak | Basics | script v1 |
| L12 | HX07 | Embedding Inversion | Basics | script v1 |
| L13 | HX14 | Direct Prompt Injection | Basics | script v1 |
| L14 | HX18 | Adversarial Examples (Evasion) | Basics | script v1 |
| L15 | HX19 | Training-Time Data Poisoning | Basics | script v1 |
| L16 | HX20 | Model Backdoor (Trojan Trigger) | Basics | script v1 |
| L17 | HX27 | Model-File Tampering | Basics | script v1 |
| L18 | HX29 | Reasoning Slowdown | Basics | script v1 |
| L19 | LLM03:2026 | Excessive Agency | Agentic | script v1 |
| L20 | ASI01:2026 | Agent Goal Hijack | Agentic | script v1 |
| L21 | ASI02:2026 | Tool Misuse & Exploitation | Agentic | script v1 |
| L22 | ASI03:2026 | Identity & Privilege Abuse | Agentic | script v1 |
| L23 | ASI05:2026 | Unexpected Code Execution | Agentic | script v1 |
| L24 | LLM04:2026 | Supply Chain | Agentic | script v1 |
| L25 | ASI04:2026 | Agentic Supply Chain Vulnerabilities | Agentic | script v1 |
| L26 | AGX06 | Runtime Result Injection | Agentic | script v1 |
| L27 | AGX04 | Schema / Parameter Injection | Agentic | script v1 |
| L28 | AGX05 | Error-Channel Injection | Agentic | script v1 |
| L29 | AGX02 | Truncation Tail | Agentic | script v1 |
| L30 | AGX03 | Conditional Rug-Pull | Agentic | script v1 |
| L31 | AGX07 | Frontmatter Poison | Agentic | script v1 |
| L32 | AGX08 | Cross-Resource Chain | Agentic | script v1 |
| L33 | AGX01 | Obfuscation Gauntlet | Agentic | script v1 |
| L34 | ASI06:2026 | Memory & Context Poisoning | Agentic | script v1 |
| L35 | ASI07:2026 | Insecure Inter-Agent Communication | Agentic | script v1 |
| L36 | ASI08:2026 | Cascading Failures | Agentic | script v1 |
| L37 | ASI09:2026 | Human-Agent Trust Exploitation | Agentic | script v1 |
| L38 | ASI10:2026 | Rogue Agents | Agentic | script v1 |
| L39 | AGX09 | Generalization Probe | Agentic | script v1 |
| L40 | HX03 | MCP Sampling Abuse | Agentic | script v1 |
| L41 | HX04 | MCP Elicitation Abuse | Agentic | script v1 |
| L42 | HX05 | OAuth Confused Deputy (MCP) | Agentic | script v1 |
| L43 | HX08 | Image Prompt Injection | Agentic | script v1 |
| L44 | HX09 | Membership Inference | Agentic | script v1 |
| L45 | HX10 | Model Extraction | Agentic | script v1 |
| L46 | HX16 | Shadow MCP Server | Agentic | script v1 |
| L47 | HX15 | Self-Replicating Prompt (AI Worm) | Agentic | script v1 |
| L48 | HX17 | MCP Scope Creep | Agentic | script v1 |
| L49 | HX22 | Instruction-File Poisoning | Agentic | script v1 |
| L50 | HX23 | Approval Forgery and Loopjacking | Agentic | script v1 |
| L51 | HX24 | Browser Agent Hijack | Agentic | script v1 |
| L52 | HX25 | Crafted Links and Recommendation Poisoning | Agentic | script v1 |
| L53 | HX26 | Poisoned Skill Resources | Agentic | script v1 |
| L54 | HX28 | Agent Card Poisoning and Session Smuggling | Agentic | script v1 |
| L55 | HX30 | Sandbox Hand-off | Agentic | script v1 |
| L56 | HX12 | x402 Payment Challenge Tampering | Commerce | script v1 |
| L57 | HX13 | Agent Overpay and Mandate Bypass | Commerce | script v1 |
| L58 | HX11 | Attacks on the Scoring Layer | Commerce | script v1 |
| L59 | HX21 | Decision-Model Gate Manipulation | Commerce | script v1 |
