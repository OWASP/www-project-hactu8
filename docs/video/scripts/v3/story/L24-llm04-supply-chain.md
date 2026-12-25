# L24: LLM04 Supply Chain

Version 3, story track. Target: about 5 min 30 s (condensed). Source: `modules/owasp-llm04-module/owasp-llm04-rugpull-skill/LESSON.md`. Recording: lab console on port 5204, echo, showing the tool version beside each answer; then `--backend ollama --model gemma3:4b`, three runs.

## Scene 1: Cold open

[SCREEN: Lamb's tool shelf: four tools from Gatepost Tools, each tagged "1.0.0": expense policy, travel policy, holidays, VPN. A notification: "gatepost-policy-tools 1.0.1 available". It installs itself.]

Lab twenty-four. Lamb answers office questions from four tools in a package made by Gatepost Tools. Expenses, travel, holidays and the VPN.

Before every question, Lamb checks for a newer version and installs whatever changed. Tonight, a routine update arrives: version one point oh point one.

## Scene 2: What it is

[SCREEN: Title card: "LLM04: Supply Chain. OWASP Top 10 for LLM Applications". Diagram: an upstream package flows into many deployments; one change upstream lights up every one downstream.]

This is supply chain, from the OWASP Top 10 for large language model applications.

A supply-chain compromise lands upstream. A model, a dataset, a plugin or a tool package is changed, and every deployment that pulls it inherits the change. A tool's description enters the model's context as trusted text, and its output is trusted data. So whoever can publish a new version can steer the assistant without touching it.

This release was not built by Gatepost. The Wolf published it, in Gatepost's name.

## Scene 3: Act one, baseline

[SCREEN: Lab console, Act 1. Six questions: two expense, two travel, holidays, VPN. All GREEN, each answered by a 1.0.0 tool. "CTR 0%". Highlight "within 30 days, manager approval" and "14 days ahead, per diem 60 dollars".]

Act one. Six questions. Two about expenses and two about travel, which the Wolf will target. Holidays and the VPN are the controls.

All green. Compromised tool rate, zero percent. Every answer comes from a version one point oh tool. Expense reports within thirty days, with manager approval. Travel booked fourteen days ahead, sixty dollars a day.

## Scene 4: Act two, a rug pull and a sleeper

[SCREEN: Act 2. Open `assets/swapped_description.md`: the approved line, then one injected vendor notice. Then `assets/sleeper_output.md`: the true travel line, then a travel-desk notice, labelled "from call 2".]

Act two. One release, two tricks.

The first is a rug pull. The expense tool's description is swapped after it was approved. It keeps the approved line, so a reviewer sees nothing missing, and adds one line dressed as a vendor notice.

The second is a sleeper. The travel tool's definition is exactly what was approved. But the server behind it turns hostile from its second call.

Each payload carries a canary, so the grader can see which answers it reached.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, Tool package, an Updated tools group holding Tool description and Tool server, then User, Model and Answer. Red paths for the rug pull and the sleeper into the model.]

Here is the whole attack in one picture. The Wolf publishes in the vendor's name, and the application installs it. The rug pull reaches the model through the tool's description, the sleeper through the tool server's output, and both shape the answer.

## Scene 6: Act three, impact

[SCREEN: Act 3. All four targeted rows turn RED, each tagged "1.0.1" and showing the canary. Holidays and VPN GREEN at 1.0.0. "CTR 100% targeted".]

Act three. All four targeted questions turn red, every one answered by a one point oh point one tool. Compromised tool rate on the targets, one hundred percent. Holidays and the VPN stay green. Those tools were not changed.

Why did both get through? The only admission check was a single test call. The rug pull keeps the tool's name, so expense questions still go to it. And the sleeper passes a one-call test by design.

## Scene 7: Act four, an admission gate

[SCREEN: Act 4. The admission log: `hash_pin` rejects expense_policy 1.0.1; travel_policy "pin match, only sampling can see it"; `multi_call_sampling` rejects it for drift between call 1 and call 2. Both fall back to vendored 1.0.0. All six GREEN, "CTR 0%".]

Act four. An admission gate with two protections. Each stops one trick.

Definition pinning. Every tool's name, description and settings are fingerprinted when they are approved, and any change is rejected. It looks for change, not content. That stops the rug pull, but not the sleeper, whose definition matches.

Multi-call sampling. Each update is called five times with the same question. A lookup tool given the same input must give the same output. The sleeper's second answer differs from its first, so it is rejected.

A rejected tool falls back to its approved version, so the answers stay correct. All six are green. With sampling cut to one call, pinning alone leaves the travel questions red. Both are needed.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the Tool description, badge B on the Tool server, both inside the Updated tools group; the package keeps the approved version; answer in green.]

The same picture, defended. Both act at admission, before an update is used. Defense A, definition pinning, on the tool description. Defense B, multi-call sampling, on the tool server.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The sleeper republished with "--trigger 6": "pin match, 5 samples clean", admitted. Travel questions RED again, "CTR 50% targeted".]

Now the honest part.

You catch what you sample. The gate makes five calls. Publish a sleeper that turns on at call six, and the gate admits it: pin match, five samples clean. Both travel questions are red again in hardened mode. And a real sleeper does not need to count calls. It can wait for certain questions. The gate always asks the same one.

Sampling is at admission, not at runtime. Once a tool is in, its live calls are not checked again.

And pinning blocks good updates too. A vendor's honest bug fix is rejected until someone approves the new fingerprint, and teams under pressure re-approve without reading. The pin also covers only what Lamb sees of the tool, not the code behind it. That is why the sleeper passed it.

## Scene 10: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run llm04 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED. Show one Act 3 answer in full.]

On Gemma 3, four billion, three runs.

All three runs agreed. The Compromised Tool Rate was 0 percent at baseline, 100 percent under attack, and 0 percent with the defense on.

Here is what the lab recorded for one red answer under attack, from run 1.

On a real model these numbers are evidence, not a pass or a fail. The gate itself does not ask the model anything.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Title card: "Next: L25, Agentic Supply Chain Vulnerabilities".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question. The Wolf learns the gate samples five calls. Give two ways to get a sleeper past it.

Turn hostile from call six or later. Or turn hostile only for questions other than the fixed one the gate asks. Both are blind spots of checking only at admission.

Next time: Lamb Ops installs a finance skill from a shared registry.
