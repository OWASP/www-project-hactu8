# Art for the video series

Status: **draft for review**. No images are generated yet.

## The idea

Big Field Jumpers Co. is run by sheep. Staff and customers are drawn as sheep who walk upright, wear working clothes and run a small farm business: the till, the laptop, the parcels, the kitchen table. Lamb, the assistant, is software, so it is always drawn on a screen. The Wolf is never drawn doing anything, only watching from the edges.

The narration does not change. It never says what species anyone is, so the pictures can do this on their own.

## Tool: Nano Banana (Gemini image models)

- **Why not Stable Diffusion:** the hard part of 100+ pictures is keeping Barb looking like Barb in every one of them. Nano Banana takes up to 4 character reference images per request and keeps them consistent; Stable Diffusion needs a trained LoRA or IP-Adapter per character to do the same. This Mac also has 13 GB of free disk space, which is tight for SDXL plus PyTorch.
- **Model:** `gemini-nano-banana-3` (set with `--model`), at 2K, 16:9. Through the Gemini API `interactions` endpoint.
- **Cost:** about 0.05 USD per 2K image at the published price (check the [pricing page](https://ai.google.dev/gemini-api/docs/pricing) before a big run). Roughly 10 character sheets, 30 story scenes and 59 lab openers, with retries, is about 300 images: about 15 USD.
- **Key:** `GEMINI_API_KEY` in the environment, never in a file. Prompts go to Google; they contain nothing but the descriptions below.
- **Watermark:** every image carries Google's invisible SynthID watermark. The videos say "Illustrations: AI-generated" in the description and end card, as the guide already does for the sign.

## Style

The first reference in every request is the previous guide sign, kept as `art/reference-sign.jpg`. The guide now shows the storybook sign made for the series (option 3, with the real OWASP logo pasted on the badge).

- **Tone (2026-12-21): a gentle, old-fashioned English nursery tale that happens to be an AI security adventure.** The art stays exactly as approved (the user liked it): inked storybook illustration, fine pen linework with warm watercolour and gouache washes, detailed wool texture, weathered wood and stone. The nursery-tale tone is carried by the narration. Laptops, phones and tills sit in that world without apology.
- Prompts and published text describe this tradition ("classic English nursery tale", "early twentieth-century picture books") and never name a real author or illustrator: the best-known names in this tradition, and their characters, are trademarks.
- Northern English hill farm: dry-stone walls, fells, slate roofs, wet green grass, low cloud.
- Palette: moss green, cream, slate grey, warm lamplight, and the farm's red knitwear. Dusk and evening light are favoured, so the pictures sit well in a dark-mode video.
- 16:9, the subject in the centre two thirds so captions fit below.
- No words in the picture unless the shot needs a sign, and then only that sign's words. No real brands or logos, except the OWASP wasp already on the sign's jumper.
- Gentle, never grim. Nobody is hurt, and the Wolf never bares its teeth.
- The Wolf appears only in shots that list it. The sign, which has the wolf in it, is passed as a style reference with every request, so every other prompt says outright that there is no wolf in the picture.

## The cast

Chosen sheets (2026-12-21): Barb 2, Pat 2, Tam 1, Ewan 1. Each character first gets a reference sheet (front, three-quarter and side view on a plain background). After review, the sheets are passed with every scene the character appears in.

| Ref | Who | As drawn |
| --- | --- | --- |
| `barb` | Barb Fell, operations lead | Herdwick sheep: dark slate-grey fleece (not white or cream), white face and legs, sturdy. Old waxed jacket over a red cable jumper, green wellies, reading glasses on a cord. Practical and tired, kind eyes. |
| `pat` | Pat Woolley, shop manager | Jacob sheep: cream fleece with brown patches, two small curled horns. Green shop apron over a red Big Field jumper, always a phone in hand. Big smile. |
| `tam` | Tam, summer intern | Young Blue-faced Leicester: long neck, Roman nose, short curly fleece. Red hoodie, lanyard, laptop covered in stickers. Eager. |
| `ewan` | Ewan Shearer, HR partner | Swaledale: black face, white muzzle, curled horns. Red cable cardigan, cream collared shirt, a folder held close. Careful, thoughtful. |
| `nan` | Nan Fell (flashbacks only) | Elderly Herdwick, silver fleece, shawl, knitting needles, by a fire. Warm sepia tones. |
| `lamb` | Lamb, the assistant | A small, round, white newborn lamb drawn in soft light, always inside a screen (laptop, phone, till display). Big curious eyes. Never physical in the room. |
| `wolf` | The Wolf | The black wolf with amber eyes from the sign. Only ever half seen: behind a sign, in a shadow, a reflection in a screen. |
| `dana` | Dana, customer | Suffolk sheep: black face and legs, oatmeal knitted cardigan, knitter's bag, a small flock of their own behind them. |
| `morag` | Morag, customer | Scottish Blackface, older, an old corded phone, wearing a Big Field jumper. |
| `collie` | Collie, the stock agent | A framed photo of the farm's old border collie, with a small glowing dog icon beside it on a screen. |

Ravi, Mei and the other customers are drawn as different breeds at laptops or phones when a scene needs them, without reference sheets. Suppliers are shown as their shopfronts or signs, not as characters.

## Workflow

1. `gen_images.py cast`: one reference sheet per character, three candidates each, into `art/cast/`. You pick one of each, and it is renamed `<ref>.png`.
2. `gen_images.py shots`: every shot in `shots.md`, with the chosen sheets, two candidates each, into `art/shots/`.
3. You pick, and the picked file is copied to the episode's media folder as `scene-NN.png`, where `build_video.py` finds it.
4. Lab episodes: the cold-open picture comes from each script's Scene 1 `[SCREEN: ...]` line (`gen_images.py labs`). The rest of a lab episode is screen recording.

Generated images are not committed until you approve them.
