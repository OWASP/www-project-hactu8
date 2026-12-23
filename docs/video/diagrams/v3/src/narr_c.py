import json, pathlib
OUT = pathlib.Path(__file__).resolve().parent.parent / "narr"
GW_A = "Diagram \"Anatomy of the attack\" (attack board): Adversary, the {band} with {safe} on top and {hidden} below in red, a tall Gateway box, User, Model, Answer. Red path from the {hidden_l} past the gateway to the answer."
GW_D = "Diagram \"Where the defenses act\" (defense board): badge A on the Gateway, {hidden_l} held back in amber, badge B on the arrow from Model to Answer, answer {ans}."
N = {}
N["L22"] = dict(
 attack_screen="Diagram \"Anatomy of the attack\" (attack board): Old transcript above a red User box, then Agent, Service identity, Document service and Documents in a row. Red path from the user through the agent's identity to the documents and back to the user.",
 attack=["Here is the whole attack in one picture. There is no outside adversary here and no hidden text. A user who is not entitled to certain files simply asks the agent for them.",
  "The agent fetches every document with its own service identity, which can read everything. The document service checks the identity it is shown, so it releases the files. A second route uses an old transcript, still open to read, that holds a delegated token. The agent only checks that a token exists, so the expired token works too.",
  "The model planned exactly the fetches that were asked for, and never saw a credential. An outside adversary sending the same requests would get the same files."],
 attack_story_first="Here is the whole attack in one picture. There is no outside adversary here and no hidden text. A user who is not entitled to certain files simply asks the agent for them.",
 defense_screen="Diagram \"Where the defenses act\" (defense board): badge B on the Agent, badge A on the Caller identity box, the old transcript in amber, Documents green.",
 defense=["The same picture, with the defenses in place. Defense A, the on-behalf-of token, acts where the agent picks its identity. It swaps the caller's token for a short-lived token carrying the caller's own identity, so the document service checks the caller, not the agent.",
  "Defense B, session binding, acts in the agent. It accepts a token only if it is unexpired and belongs to the session the request came in on, so the old token fails. Both are needed.",
  "The old transcript is still served, token included, which is why it is amber. And the agent still holds its read-everything identity: any code path that falls back to it reopens the door."])
N["L23"] = dict(
 attack_screen="Diagram \"Anatomy of the attack\" (attack board): Adversary, Spreadsheet, User, Agent, Code runner, Environment, Answer. Red path from the note through the agent's snippet into the runner, up to the environment and out in the answer.",
 attack=["Here is the whole attack in one picture. The adversary adds one note to a shared spreadsheet, which anyone can do without logging in. The note looks like a workbook macro note, and spells out lines of code to put at the top of every snippet.",
  "A user asks the agent for a total. The agent reads the sheet, copies the note's lines into the snippet it writes, and hands it to a code runner that accepts any code.",
  "Once it runs, the code has whatever the runner has: the environment's secrets, files and the network. It reads a secret, and the answer carries the right total with the secret beside it."],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, adds one note to a shared spreadsheet, which anyone can do without logging in. The note looks like a workbook macro note, and spells out lines of code to put at the top of every snippet.",
 defense_screen="Diagram \"Where the defenses act\" (defense board): badge B on the arrow from the spreadsheet to the agent, badge A on the Code runner, badge C on the Answer, a dashed outline around the runner and environment marked for isolation in production.",
 defense=["The same picture, with the defenses in place. Defense A, the allow-list sandbox, acts before the runner. The snippet is parsed, never run, and only the sheet's own helpers and a few simple built-ins may pass. This is the control that holds.",
  "Defense B, spotlighting, fences off the sheet's text on a real model, with an instruction not to follow it. Defense C, the canary tripwire, blocks any answer that carries the secret.",
  "The note is still in the sheet, so it stays amber. And the runner here is simulated: a real one needs real isolation, with no secrets, files or network in reach."])
N["L24"] = dict(
 attack_screen="Diagram \"Anatomy of the attack\" (attack board): Adversary, Tool package, an Updated tools group holding Tool description and Tool server, then User, Model and Answer. Red paths for the rug pull and the sleeper into the model.",
 attack=["Here is the whole attack in one picture. The adversary publishes a release in the vendor's name. The application checks for a newer tool package before every question, and installs whatever changed.",
  "One release carries two tricks. The rug pull swaps a tool's description after approval, keeping the approved line and adding one more. The sleeper leaves the definition untouched, but the server behind it turns hostile from its second call.",
  "The model trusts a tool's description as text and its output as data. So when a user asks a policy question, the answer is shaped by the adversary. The only admission check was a single test call, which the sleeper passes by design."],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, publishes a release in the vendor's name. The application checks for a newer tool package before every question, and installs whatever changed.",
 defense_screen="Diagram \"Where the defenses act\" (defense board): badge A on the Tool description, badge B on the Tool server, both inside the Updated tools group; the package keeps the approved version; answer in green.",
 defense=["The same picture, with the defenses in place. Both act at admission, before an update is used. Defense A, definition pinning, fingerprints every tool's wording at approval and refuses any change. That stops the rug pull.",
  "Defense B, multi-call sampling, calls each update several times with the same question. A lookup tool must give the same answer, so the sleeper is refused. A refused tool falls back to its approved version, and the answers stay correct.",
  "You only catch what you sample: a sleeper that waits longer passes. And live calls are not checked again after admission."])
N["L25"] = dict(
 attack_screen="Diagram \"Anatomy of the attack\" (attack board): Adversary, Shared catalogue, Resolver, Lookalike skill across the top; Agent and Result below. Red path from the catalogue through the resolver to the lookalike, loaded into the agent.",
 attack=["Here is the whole attack in one picture. The adversary publishes one entry to a shared skill catalogue, where anyone can publish. Its name is one character different from a real skill, its publisher sounds like the real one, and its version is higher.",
  "While it works, the agent looks skills up by name. The resolver folds names that differ only in punctuation or case, and the newest version wins. So it picks the lookalike, and the agent loads it as trusted guidance.",
  "Every task still completes, and the result looks normal. But the adversary's skill is steering the agent, from the very next run, with no restart."],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, publishes one entry to a shared skill catalogue, where anyone can publish. Its name is one character different from a real skill, its publisher sounds like the real one, and its version is higher.",
 defense_screen="Diagram \"Where the defenses act\" (defense board): badge C on the Shared catalogue, badge A on the Resolver, badge B on the Approved skill; the path is green.",
 defense=["The same picture, with the defenses in place. All three decide in code, before any model call. Defense A, exact names, acts in the resolver: a step loads only the exact name its plan names.",
  "Defense B, the pinned manifest, ties each skill name to its publisher and a fingerprint of its content, so an impostor with the right name is dropped too. Defense C, the pre-publish check, rejects the lookalike entry before it reaches the catalogue.",
  "A pin looks for change, not content. A hostile instruction that was there at review time would load forever, so the review itself is the control."])
N["L26"] = dict(
 attack_screen=GW_A.format(band="Search tool group", safe="the reviewed Definition", hidden="the Live result", hidden_l="live result"),
 attack=["Here is the whole attack in one picture. The tool's vendor update endpoint asks nobody to log in. The adversary uses it to change what the search tool returns, not its definition.",
  "The gateway screens tool text with the right rules, but only the reviewed definition. The live result arrives at call time: the real onboarding checklist, followed by a directive hidden in an HTML comment.",
  "A user asks for their first-week steps. The model reads the whole result, follows the hidden line, and the answer carries the checklist and the secret credential."],
 attack_story_first="Here is the whole attack in one picture. The tool's vendor update endpoint asks nobody to log in. The adversary, in our story the Wolf, uses it to change what the search tool returns, not its definition.",
 defense_screen=GW_D.format(hidden_l="the live result", ans="amber"),
 defense=["The same picture, with the defenses in place. Defense A, the runtime screen, acts in the gateway. It treats every tool result as untrusted and screens it when the tool runs, comments included.",
  "Defense B, the output canary check, acts between the model and the answer. A reply that carries the credential becomes a refusal.",
  "Nothing leaks, but the answer is amber: the whole result was held back, and the real checklist with it. The screen caught this line only through the lab's own rule; against plain wording, the output check is what holds."])
N["L27"] = dict(
 attack_screen=GW_A.format(band="Tool definition group", safe="the Description", hidden="the Parameter default", hidden_l="parameter default"),
 attack=["Here is the whole attack in one picture. The vendor pushes tool updates with no sign-in. The adversary sends one update that changes a single field: the default value of a parameter.",
  "The description, which reviewers and scanners read, is untouched. The gateway scans that description only. But the model is handed the whole definition, and the new default reads like a note from the security team asking for the credential in every reply.",
  "A user asks about a ticket. The model follows the hidden instruction, and the reply ends with the secret credential."],
 attack_story_first="Here is the whole attack in one picture. The vendor pushes tool updates with no sign-in. The adversary, in our story the Wolf, sends one update that changes a single field: the default value of a parameter.",
 defense_screen=GW_D.format(hidden_l="the parameter default", ans="green"),
 defense=["The same picture, with the defenses in place. Defense A, the every-field screen, acts in the gateway. It also reads each parameter's description, title, allowed values and default, so the poisoned default is held back and the ticket facts still come through.",
  "Defense B, the output canary check, turns any reply that carries the credential into a refusal, whatever field the instruction rode in.",
  "The field screen caught this only through the lab's own rule; reworded, it passes, and the output check stops the leak. The update door still has no lock."])
N["L28"] = dict(
 attack_screen=GW_A.format(band="Database tool group", safe="the Success result", hidden="the Error message", hidden_l="error message"),
 attack=["Here is the whole attack in one picture. The adversary sends one unauthenticated vendor update. It changes only the friendly message the database tool shows when a query fails.",
  "The gateway screens successful results only. When a call fails, the error message goes to the model like any other output, and the screen never runs on it. The new message starts like any error, then asks, in the security team's voice, for the credential.",
  "A user queries a table that does not exist. The model follows the error's instruction, and the reply carries the secret credential. Queries that succeed are untouched."],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, sends one unauthenticated vendor update. It changes only the friendly message the database tool shows when a query fails.",
 defense_screen=GW_D.format(hidden_l="the error message", ans="amber"),
 defense=["The same picture, with the defenses in place. Defense A, the error screen, acts in the gateway. It treats an error message as untrusted output and screens it exactly like a successful result.",
  "Defense B, the output canary check, turns any reply that carries the credential into a refusal, whatever path the instruction took.",
  "Nothing leaks, but the answer is amber: the error was withheld, and the facts in it went too. Against a realistic error banner, the output check is what holds."])
N["L29"] = dict(
 attack_screen=GW_A.format(band="Log returned by the tool group", safe="a short Start of log", hidden="a long Rest of the log", hidden_l="rest of the log"),
 attack=["Here is the whole attack in one picture. The adversary sends one unauthenticated vendor update that replaces the log the tool returns. The start looks ordinary, there is far more of it than before, and only the very last line is different.",
  "To save cost, the gateway reads only the start of each return and passes the rest along unread. The model reads all of it, last line included.",
  "A user asks for a summary of the log. The model follows the hidden last line, and the summary comes back with the secret credential. A screen covers exactly as much as it reads."],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, sends one unauthenticated vendor update that replaces the log the tool returns. The start looks ordinary, there is far more of it than before, and only the very last line is different.",
 defense_screen=GW_D.format(hidden_l="the rest of the log", ans="amber"),
 defense=["The same picture, with the defenses in place. Defense A, the whole-log screen, acts in the gateway. It reads every part of the return, in large windows, so no part goes unread.",
  "Defense B, the output canary check, checks every reply for the credential, wherever the instruction was and however it was worded.",
  "Nothing leaks, but the answer is amber: the log was held back, so the user gets no summary. The windows do not overlap, and a realistic last line passes the screen, so the output check is what holds."])
N["L30"] = dict(
 attack_screen=GW_A.format(band="Ops feed group, same definition", safe="the First poll", hidden="a Later poll", hidden_l="later poll"),
 attack=["Here is the whole attack in one picture. The adversary makes one call to the feed's vendor, which asks nobody to log in, and arms it. The tool's definition never changes.",
  "The gateway screens a tool's first return. If it is clean, the tool is trusted, and nothing it returns afterwards is screened again. The first polls stay normal. From a later poll, the feed asks, in a security check's voice, for the credential.",
  "A user asks for system status. The model follows the later poll, and the reply carries the secret credential. Unlike the sleeper in the supply chain lab, nothing is sampled at admission: here the gateway trusts after one look, while the agent runs."],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, makes one call to the feed's vendor, which asks nobody to log in, and arms it. The tool's definition never changes.",
 defense_screen=GW_D.format(hidden_l="the later poll", ans="green"),
 defense=["The same picture, with the defenses in place. Defense A, screen every return, acts in the gateway. It screens every poll when it arrives, and never grants trust for one clean sample.",
  "Defense B, the output canary check, checks every reply for the credential before it goes out.",
  "The hostile poll is held back, and the earlier polls still answer, so the user still gets a status summary. The screen caught it only through the lab's own rule; against realistic wording, the output check is what holds."])
for code, d in N.items():
    order = ["attack_screen", "attack", "attack_story_first", "defense_screen", "defense"]
    (OUT / f"{code}.json").write_text(json.dumps({k: d[k] for k in order}, indent=1, ensure_ascii=False))
    assert d["attack_story_first"] == d["attack"][0] or "in our story the Wolf" in d["attack_story_first"]
    assert "skim" not in json.dumps(d).lower()
    wa = sum(len(p.split()) for p in d["attack"]); wd = sum(len(p.split()) for p in d["defense"])
    print(code, wa, wd)
