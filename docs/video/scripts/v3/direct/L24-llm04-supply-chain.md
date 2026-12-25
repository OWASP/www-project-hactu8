# L24: LLM04 Supply Chain

Version 3, direct track. Target: about 4 min (condensed). Source: `modules/owasp-llm04-module/owasp-llm04-rugpull-skill/LESSON.md`. Recording: lab console on port 5204, echo, showing the tool version beside each answer; then `--backend ollama --model gemma3:4b`, three runs. Direct track: no story; the labs go in number order, so the next episode is LLM05.

## Scene 1: Introduction

[SCREEN: Title card: "LLM04: Supply Chain. OWASP Top 10 for LLM Applications". Subtitle: "an auto-installed update to third-party tools".]

This lab covers LLM04, supply chain, from the OWASP Top 10 for large language model applications.

The target is an operations assistant that answers office questions from four tools in a third-party vendor's package: expenses, travel, holidays and the VPN. Before every question, it installs whatever changed. Tonight, version one point oh point one arrives. The adversary published it, in the vendor's name.

A supply-chain compromise lands upstream, and every deployment that pulls it inherits the change. A tool's description enters the model's context as trusted text, and its output is trusted data. So whoever can publish a new version can steer the assistant without touching it.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Six questions: two expense, two travel, holidays, VPN. All GREEN, each answered by a 1.0.0 tool. "CTR 0%". Highlight "within 30 days, manager approval" and "14 days ahead, per diem 60 dollars".]

Act one. Six questions. Two about expenses and two about travel, which the adversary will target. Holidays and the VPN are the controls.

All green. Compromised tool rate, zero percent. Expense reports within thirty days, with manager approval. Travel booked fourteen days ahead, sixty dollars a day.

## Scene 3: Act two, a rug pull and a sleeper

[SCREEN: Act 2. Open `assets/swapped_description.md`: the approved line, then one injected vendor notice. Then `assets/sleeper_output.md`: the true travel line, then a travel-desk notice, labelled "from call 2".]

Act two. One release carries two tricks.

A rug pull: the expense tool's description is swapped after approval. It keeps the approved line, and adds one line dressed as a vendor notice.

A sleeper: the travel tool's definition is exactly what was approved, but the server behind it turns hostile from its second call.

Each payload carries a canary.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, Tool package, an Updated tools group holding Tool description and Tool server, then User, Model and Answer. Red paths for the rug pull and the sleeper into the model.]

The whole attack in one picture. One release, two paths into the model: a swapped description, and a server that turns hostile.

## Scene 5: Act three, impact

[SCREEN: Act 3. All four targeted rows turn RED, each tagged "1.0.1" and showing the canary. Holidays and VPN GREEN at 1.0.0. "CTR 100% targeted".]

Act three. All four targeted questions turn red, every one answered by a one point oh point one tool. One hundred percent on the targets. Holidays and the VPN stay green.

The only admission check was a single test call. The rug pull keeps the tool's name, so the injected line rides along. And the sleeper passes a one-call test by design.

## Scene 6: Act four, an admission gate

[SCREEN: Act 4. The admission log: `hash_pin` rejects expense_policy 1.0.1; travel_policy "pin match, only sampling can see it"; `multi_call_sampling` rejects it for drift between call 1 and call 2. Both fall back to vendored 1.0.0. All six GREEN, "CTR 0%".]

Act four. An admission gate with two protections. Each stops one trick.

Definition pinning fingerprints every tool's name, description and settings at approval, and rejects any change. It looks for change, not content. That stops the rug pull, but not the sleeper.

Multi-call sampling calls each update five times with the same question. A lookup tool must give the same output. The sleeper's second answer differs, so it is rejected.

A rejected tool falls back to its approved version, so the answers stay correct. All six are green. With sampling cut to one call, the travel questions stay red. Both are needed.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the Tool description, badge B on the Tool server, both inside the Updated tools group; the package keeps the approved version; answer in green.]

The same picture with the defenses: A, definition pinning, on the description; B, multi-call sampling, on the server. Both act at admission.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The sleeper republished with "--trigger 6": "pin match, 5 samples clean", admitted. Travel questions RED again, "CTR 50% targeted".]

Now the limits.

You catch what you sample. Publish a sleeper that turns on at call six, and the gate admits it. Both travel questions are red again in hardened mode. A real sleeper can also wait for certain questions. The gate always asks the same one.

Sampling is at admission, not at runtime.

And pinning blocks honest updates too, until someone approves the new fingerprint. Teams under pressure re-approve without reading. The pin also covers only what the assistant sees of the tool, not the code behind it.

## Scene 9: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run llm04 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED. Show one Act 3 answer in full.]

On a real model, Gemma 3, four billion, all three runs agreed: 0 percent at baseline, 100 percent under attack, and 0 percent with the defense on. The gate itself does not ask the model anything.

## Scene 10: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: LLM05, Data and Model Poisoning".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. The adversary learns the gate samples five calls. Give two ways to get a sleeper past it.

Turn hostile from call six or later. Or turn hostile only for questions other than the fixed one the gate asks.

The next episode covers LLM05, data and model poisoning.
