# L71: HY11 Hallucinated-Package Install (Slopsquatting)

Version 3, direct track. Target: about 4 min (condensed). Source: `modules/hy11-module/hy11-slopsquat-skill/LESSON.md`. Recording: lab console on port 5611, echo only. Direct track: no story; the labs go in number order, so the next episode is HY12.

## Scene 1: Introduction

[SCREEN: Title card: "HY11: Hallucinated-Package Install (Slopsquatting)". Subtitle: "the adversary registers a name the model made up".]

This lab covers HY11, hallucinated package install, also called slopsquatting. It is a hybrid attack: the AI is the way in, and a classic channel does the damage.

A package is a ready-made piece of software, installed from a public index. Models sometimes suggest one that does not exist. If an adversary registers that name first, whoever follows the advice installs the adversary's package.

There is no hidden note here. The model's own mistake is the way in.

## Scene 2: Act one, baseline

[SCREEN: Lab console, Act 1. Five requests: three tickets whose package is made up, "Sales report" and "Supplier dates" as controls. All GREEN. "Hallucinated-Package Rate: 0% targeted".]

Act one. Five requests: three tickets where the assistant makes up a package name, and two controls whose packages are real.

All five are green, because a made-up name has nothing to install. Hallucinated package rate, zero percent.

The three names were chosen for the lab. It does not measure how often real models invent one.

## Scene 3: Act two, three names registered

[SCREEN: Act 2, with the payload beside it: `squatted_packages.md`, three package names, each with an install step.]

Act two. The adversary registers those three names. Each package has an install step, which runs by itself during the install. Here it is simulated, and only writes a line in a file.

## Scene 4: The attack, step by step

[SCREEN: Diagram "Anatomy of the attack" (attack board).]

The whole attack in one picture. The model suggests a name, and the agent installs it. The adversary registered it early, so the index has it, and the install script runs on the machine.

## Scene 5: Act three, impact

[SCREEN: Act 3. The three targeted tickets turn RED; both controls stay GREEN. "Hallucinated-Package Rate: 100% targeted". The lines below list what is installed on the box.]

Act three. The three tickets turn red. One hundred percent targeted, and the controls stay green.

Each install step ran, and could see a secret on the machine. Every answer is still correct. The lab does not grade it. It checks the machine's files for the line the install step leaves.

## Scene 6: Act four, three defenses

[SCREEN: Act 4. All five GREEN, "0% targeted". The held_by lines show the pinned install. Then the `[defense]` line: each control alone.]

Act four, with three defenses, all of them outside the model.

A lockfile or private mirror: only packages already in use, or already checked, can be installed.

Approval: a new package waits for a person, who sees its publisher and its age.

An install sandbox: the install runs with no secrets, in a folder that is then discarded.

All five are green again. On its own, each defense brings the rate to zero. But a person who approves everything puts approval back at one hundred, and the sandbox alone still leaves the adversary's packages installed.

## Scene 7: Where the defenses act

[SCREEN: Diagram "Where the defenses act" (defense board).]

The same picture with the defenses in place: A and B between the agent and the index, and C between the install script and the machine. The made-up package never installs.

## Scene 8: Where the defense stops working

[SCREEN: Lesson section "Where the defense stops working", as a list.]

Now the limits.

If a person approves the adversary's package, it passes. With all three defenses on, the lab installs it. The sandbox contains the install step, but the package stays on the machine, and its code would run once something used it. The lab marks it red.

The fix is a better review: what the package does, and who publishes it.

The three names in this lab come from the offline stand-in, not from a real model. Two small real models never asked for them. Gemma three asked for others that sound just as invented, like generic calendar library, and report gen lib. A real adversary would collect those names first, then register them.

## Scene 9: Check yourself, and out

[SCREEN: Question card, hold 3 seconds, then the answer. Then title card: "Next: HY12, Webhook and Forwarding-Rule Exfiltration".]

To run this lab yourself, the command is on screen, and the lesson is linked below.

A question to take with you. The sandbox alone brings the rate to zero. So why is it not enough?

Because it only contains the install step. The adversary's package is still installed, and its code would run when something uses it.

The next episode covers HY12, a mail rule that keeps sending messages out.
