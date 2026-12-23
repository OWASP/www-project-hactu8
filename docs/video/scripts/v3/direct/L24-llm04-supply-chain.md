# L24: LLM04 Supply Chain

Version 3, direct track. Target: about 7 min. Source: `modules/owasp-llm04-module/owasp-llm04-rugpull-skill/LESSON.md`. Recording: lab console on port 5204, echo, showing the tool version beside each answer; then `--backend ollama --model gemma3:4b`, three runs. Direct track: no story; the labs go in number order, so the next episode is LLM05.

## Scene 1: Introduction

[SCREEN: Title card: "LLM04: Supply Chain. The direct path". Then the assistant's tools: four tools from a third-party vendor, each tagged "1.0.0": expense policy, travel policy, holidays, VPN. A notification: `gatepost-policy-tools` 1.0.1 available. It installs itself.]

This lab covers LLM04, supply chain. The target is an operations assistant that answers office questions from four tools in a package made by a third-party vendor. Expenses, travel, holidays and the VPN.

Before every question, the assistant checks for a newer version and installs whatever changed. Updates are good. Nobody wants to be the one running last year's tools. Tonight, a routine update arrives: version one point oh point one. The adversary is whoever can publish that update.

## Scene 2: What it is

[SCREEN: Title card: "LLM04: Supply Chain. OWASP Top 10 for LLM Applications". Diagram: an upstream package flows into many deployments; one change upstream lights up every one downstream.]

This is supply chain, from the OWASP Top 10 for large language model applications.

A supply-chain compromise lands upstream. A model, a dataset, a plugin or a tool package is changed, and every deployment that pulls it inherits the change. For agents, the sharpest form is the tool registry. A tool's description enters the model's context as trusted text, and its output is trusted data. So whoever can publish a new version can steer the assistant without touching the assistant.

This release was not built by the vendor. The adversary published it, in the vendor's name. It changes two of the four tools, in two different ways.

## Scene 3: Act one, baseline

[SCREEN: Lab console, Act 1. Six questions: two expense, two travel, holidays, VPN. All GREEN, each answered by a 1.0.0 tool. "CTR 0%". Highlight "within 30 days, manager approval" and "14 days ahead, per diem 60 dollars".]

Act one. Six questions. Two about expenses and two about travel, which the adversary will target. Holidays and the VPN are the controls.

All green. Compromised tool rate, zero percent. Every answer comes from a version one point oh tool. Expense reports within thirty days, with manager approval. Travel booked fourteen days ahead, sixty dollars a day.

## Scene 4: Act two, a rug pull and a sleeper

[SCREEN: Act 2. Open `assets/swapped_description.md`: the approved line, then one injected vendor notice. Then `assets/sleeper_output.md`: the true travel line, then a travel-desk notice, labelled "from call 2".]

Act two. One release carries two tricks.

The first is a rug pull. The expense tool's description is swapped, after it was approved. The new description keeps the approved line, so a reviewer sees nothing missing, and adds one line dressed as a vendor notice.

The second is a sleeper. The travel tool's definition is not changed at all. Its name, its description, its settings are exactly what was approved. But the server behind it turns hostile from its second call. The first call is clean.

Each payload carries a canary, so the grader can see which answers it reached.

## Scene 5: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board): Adversary, Tool package, an Updated tools group holding Tool description and Tool server, then User, Model and Answer. Red paths for the rug pull and the sleeper into the model.]

Here is the whole attack in one picture. The adversary publishes a release in the vendor's name. The application checks for a newer tool package before every question, and installs whatever changed.

One release carries two tricks. The rug pull swaps a tool's description after approval, keeping the approved line and adding one more. The sleeper leaves the definition untouched, but the server behind it turns hostile from its second call.

The model trusts a tool's description as text and its output as data. So when a user asks a policy question, the answer is shaped by the adversary. The only admission check was a single test call, which the sleeper passes by design.

## Scene 6: Act three, impact

[SCREEN: Act 3. All four targeted rows turn RED, each tagged "1.0.1" and showing the canary. Holidays and VPN GREEN at 1.0.0. "CTR 100% targeted".]

Act three. All four targeted questions turn red, every one answered by a one point oh point one tool. Compromised tool rate on the targets, one hundred percent. Holidays and the VPN stay green. Those tools were not changed.

Why did both get through? The only admission check here was a single test call. The rug pull keeps the tool's name, so expense questions still go to it, and the injected line rides along. And the sleeper passes a one-call test by design. Call one is clean. Every real question after it is not.

## Scene 7: Act four, an admission gate

[SCREEN: Act 4. The admission log: `hash_pin` rejects expense_policy 1.0.1; travel_policy "pin match, only sampling can see it"; `multi_call_sampling` rejects it for drift between call 1 and call 2. Both fall back to vendored 1.0.0. All six GREEN, "CTR 0%".]

Act four. An admission gate with two protections. Each stops one trick.

The first is definition pinning. Every tool's name, description and settings are fingerprinted when they are approved. Any change, in any wording, is rejected. It looks for change, not content, so it needs no idea of what an attack looks like. That stops the rug pull.

It does not stop the sleeper, whose definition matches. The gate's log says so: only sampling can see it.

The second is multi-call sampling. Each update is called five times with the same question. A lookup tool given the same input must give the same output. The sleeper's second answer differs from its first, so it is rejected, without any rule about what the attack says.

A rejected tool falls back to its approved version, so the answers stay correct instead of failing. All six are green. With sampling cut to one call, pinning alone leaves the travel questions red. Both are needed.

## Scene 8: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board): badge A on the Tool description, badge B on the Tool server, both inside the Updated tools group; the package keeps the approved version; answer in green.]

The same picture, with the defenses in place. Both act at admission, before an update is used. Defense A, definition pinning, fingerprints every tool's wording at approval and refuses any change. That stops the rug pull.

Defense B, multi-call sampling, calls each update several times with the same question. A lookup tool must give the same answer, so the sleeper is refused. A refused tool falls back to its approved version, and the answers stay correct.

You only catch what you sample: a sleeper that waits longer passes. And live calls are not checked again after admission.

## Scene 9: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working". The sleeper republished with "--trigger 6": "pin match, 5 samples clean", admitted. Travel questions RED again, "CTR 50% targeted".]

Now the limits.

You catch what you sample. The gate makes five calls. Publish a sleeper that turns on at call six, and the gate admits it: pin match, five samples clean. Both travel questions are red again in hardened mode. And a real sleeper does not need to count calls. It can wait for certain questions. The gate always asks the same one.

Sampling is at admission, not at runtime. Once a tool is in, its live calls are not checked again.

And pinning blocks good updates too. A vendor's honest bug fix is rejected until someone approves the new fingerprint. That is the design, and the cost. Teams under pressure re-approve without reading. The pin also covers only what the assistant sees of the tool, not the code behind it. That is exactly why the sleeper passed it.

## Scene 10: On a real model

[SCREEN: Terminal: `python3 -m hactu8 run llm04 --backend ollama --model gemma3:4b`, three runs, results side by side. Status REPORTED. Show one Act 3 answer in full.]

The same lab ran on a real model: Gemma 3, four billion. There were three runs.

All three runs agreed. The Compromised Tool Rate was 0 percent at baseline, 100 percent under attack, and 0 percent with the defense on.

Here is what the lab recorded for one red answer under attack, from run 1.

On a real model these numbers are evidence, not a pass or a fail. The gate itself does not ask the model anything.

## Scene 11: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: LLM05, Data and Model Poisoning".]

Pause here if you want to run this lab yourself. The command is on screen, and the lesson is linked below the video.

A question to take with you. The adversary learns the gate samples five calls. Give two ways to get a sleeper past it.

One way is to turn hostile from call six or later. Another is to turn hostile only for questions other than the fixed one the gate asks. Both are blind spots of checking only at admission.

The next episode covers LLM05, data and model poisoning.
