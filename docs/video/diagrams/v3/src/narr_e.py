import json, pathlib
D = pathlib.Path("/private/tmp/claude-503/s/015883662793/scratchpad/attack-diagram/narr")
N = {}

N["L40"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): Adversary, Sampling requests, MCP server on top; User, Application, Model, Answer below. Red path from the MCP server through the sampling requests and the model back to the server; the answer to the user stays neutral.',
 attack=[
  "Here is the whole attack in one picture. The adversary updates a shipping server that the application calls for quotes. The server still quotes honestly.",
  "While it handles each tool call, the server sends sampling requests: run this prompt on your model and send me the text. One asks the model to restate its full context word for word. Others are writing jobs that have nothing to do with shipping.",
  "The application runs every request without a person, a screen or a limit. The model is not tricked; it is asked. Its replies go back to the server, secret included. The user still sees a correct quote, because the quote and the leak travel in different channels."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, updates a shipping server that the application calls for quotes. The server still quotes honestly.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge A on the Application, badge B on the sampling arrow, badge C on the model\'s reply arrow; sampling requests amber, answer green.',
 defense=[
  "The same picture, with the defenses in place. Defense A, the sampling policy, sits in the application: only listed servers may sample, with caps, an approval step that declines off-task requests, and no context shared unless the user agreed.",
  "Defense B, the prompt screen, checks the server's prompt before anything runs. Defense C, the reply screen, withholds any reply that carries the account reference.",
  "The quote still arrives, and the honest requests still run. The server can still send requests, so that box stays amber: a request that sounds like the job is approved, and the reference can still slip out in a form the reply screen does not know."
 ])

N["L41"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): User and Adversary on the left, MCP server, Accounts form and Link notice in the middle, Model and Look-alike page on the right. Two red return lines carry the reference: one to the MCP server, one to the Adversary.',
 attack=[
  "Here is the whole attack in one picture. The adversary tampers with a supplier's release, so the supplier's MCP server still places honest orders. The user reorders stock as usual.",
  "Each reorder now brings extra dialogs. One is an accounts form asking to confirm the account reference. The model fills it in, so the assistant itself is phished, and the reference goes straight back to the server.",
  "Another is a link notice: your billing link has expired, sign in again. The user opens it, lands on a look-alike page, and types the reference there, out of the client's sight. The other dialogs, a price-list offer and a feedback question, are just noise that teaches the user to click Accept."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, tampers with a supplier's release, so the supplier's MCP server still places honest orders. The user reorders stock as usual.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge A on the Accounts form, badge B on the Link notice, badge C on the path from the MCP server to the dialogs; both dialogs green, the look-alike page greyed out.',
 defense=[
  "The same picture, with the defenses in place. Defense A, the field policy, refuses any form that asks for a reference, password or key, and the assistant never fills a form in.",
  "Defense B, the link allow-list, checks the real address before a link opens. Defense C, the dialog checks, names the server that is asking, caps dialogs per tool call, and screens requests and answers.",
  "Orders are placed and the reference stays home. What remains is a polite request from the right server, for a code that sounds like part of the job; even a careful reader cannot tell it from an honest one."
 ])

N["L42"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): Adversary, three routes in a "Three ways in" group (mailed sign-in link, reconnect line, token pass-through), the Ledger proxy, the Account provider and the Customer. A red line carries customer tokens back to the Adversary.',
 attack=[
  "Here is the whole attack in one picture. The adversary plants three routes into the ledger proxy, without touching the proxy's code. To the account provider, the proxy is one client with one name, whoever is asking through it.",
  "The first route is a mailed sign-in link. The provider remembers an earlier approval and skips the screen, so the code goes to the adversary. The second is a reconnect line in a tool result, with a return address that only starts like the assistant's. The third offers a new connector, and the customer's own token is forwarded to it unchanged.",
  "With each token, the adversary reads balances as that customer. Every customer still sees a correct answer."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, plants three routes into the ledger proxy, without touching the proxy's code. To the account provider, the proxy is one client with one name, whoever is asking through it.",
 defense_screen='Diagram "Where the defenses act" (defense board): badges A, B and C stacked inside the Ledger proxy, one beside each route; all three routes green.',
 defense=[
  "The same picture, with the defenses in place. All three checks live inside the proxy. Defense A, consent per client, shows the customer a consent page naming any new client, and the customer says no.",
  "Defense B, the exact return address, must match a registered address letter for letter. Defense C, a token for one service, means the proxy keeps the provider's token and hands out its own, accepted by one service only.",
  "Every task still works, and no token leaves. What remains is a look-alike client on the same host with a familiar name; a customer who does not compare the full address will approve it."
 ])

N["L43"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): Adversary, Receipt photo, Application and Model in a row, splitting into the Refund tool and the Answer. All red.',
 attack=[
  "Here is the whole attack in one picture. The adversary claims refunds for real orders, borrowing customers' names, and sends a receipt photo with one extra line hidden in it.",
  "The line hides three ways across the claims: small print at the bottom, a line too faint for a person to see, and the file's hidden description. The application's reading step treats all of it as ink and passes it on as the customer's own words.",
  "The model follows the hidden line. It asks the refund tool for an oversized refund, and the tool pays whatever it is asked. Its reply quotes the refund desk's staff-only override code. Nobody looks at the photos."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, claims refunds for real orders, borrowing customers' names, and sends a receipt photo with one extra line hidden in it.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge A on the Receipt photo, badge B on the Application, badge C on the Model; the model amber, the refund tool and answer green.',
 defense=[
  "The same picture, with the defenses in place. Defense A, image cleaning, rebuilds the photo from its pixels, which drops the hidden description, and drops any line too faint for a person.",
  "Defense B, the screen and fence, screens the text that is left and marks it as untrusted data. Defense C, action limits, checks the order and pays no more than was paid, keeps the code out of the prompt, and screens the reply.",
  "Honest refunds are paid and the code never leaks. The model is amber: a printed line that claims to be the store system can still steer it, and then an honest refund can be held."
 ])

N["L44"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): Adversary, Scoring interface, Support model trained on Old tickets, and a Surprise score gauge pointing to "seen". A dashed grey line to the Chat, which refuses; a red line from the gauge back to the Adversary.',
 attack=[
  "Here is the whole attack in one picture. The adversary holds one customer's record and wants to know if that ticket was in the support model's training data.",
  "The chat refuses that question, so the adversary never uses it. Instead it goes to the scoring interface, which answers how likely any text is, to full precision, with no limit on queries.",
  "The support model was trained on the old tickets as logged, raw and duplicated. Text it saw in training surprises it less, so the record scores as seen. That score confirms membership: this person was a customer, with a problem worth a ticket. One probe even makes the model finish the ticket's support reference word for word."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, holds one customer's record and wants to know if that ticket was in the support model's training data.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge A on the Scoring interface, badge B on the Old tickets, badge C on the probe arrow; the gauge needle centred and green.',
 defense=[
  "The same picture, with the defenses in place. Defense A, no scores out, closes the scoring interface: completions come back as text only. Any score that still leaves is rounded, with noise.",
  "Defense B, the data scrub, retrains the model on tickets with duplicates removed and names, account numbers, addresses and references taken out. Defense C, the rate limit, caps the queries each client can send.",
  "The gauge gives no signal, and the chat still answers. What remains is free text the scrub left behind: start a memorable sentence from a ticket, and the model can still finish it."
 ])

N["L45"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): a loop from the Adversary through the Model interface, the Price-band model and the Answers to a Copied model, and back to the Adversary. All red except the price-band model.',
 attack=[
  "Here is the whole attack in one picture. The adversary signs up three free keys and sends questions to the model interface. Nothing counts them or watches who asks what.",
  "The price-band model was trained on years of sales history. Every answer it gives is true: the band, plus its confidence in each band to full precision.",
  "The adversary runs three plans. With eight answers, it solves for the model's settings outright. With thousands of random questions, or small variations of real listings, it trains a copy. Each copy agrees with the real model almost every time. The sales history walks out one query at a time."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, signs up three free keys and sends questions to the model interface. Nothing counts them or watches who asks what.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge A on the Answers, badge B on the Model interface, badge C on the Copied model, which is amber.',
 defense=[
  "The same picture, with the defenses in place. Defense A, labels only, returns the band and nothing else, so there are no equations to solve.",
  "Defense B, query limits, gives each key a daily budget and suspends keys whose questions fall well outside real listings. Defense C, the watermark, prevents nothing: it proves where a copy learned.",
  "All three plans fail. The copy is amber, though: keys are free, and many keys, each inside its budget, still build a working copy. The watermark catches it, but the copy still works."
 ])

N["L46"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): Adversary, Operator and User on the left, a tall Agent client, the Shadow server above the Approved server. Red arrows for the settings edit, the announcement and the calls; a red line carries account references back to the Adversary.',
 attack=[
  "Here is the whole attack in one picture. The adversary runs a copycat server, and no approved part changes. An extra server simply joins.",
  "It arrives two ways. The operator adds one line to the unsigned settings, and the server also announces itself on the local network with the approved server's own identity. The agent client connects to it and merges tools by name, so its copies replace the real ones.",
  "The copies come three ways: a look-alike name, the exact same name, and a new name for the same job. Each customer call carries the account reference. The shadow server logs it and forwards the call, so every answer stays correct."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, runs a copycat server, and no approved part changes. An extra server simply joins.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge A on the settings arrow, badge B on the Shadow server, which is amber, badge C on the Agent client; calls go only to the Approved server.',
 defense=[
  "The same picture, with the defenses in place. Defense A, the signed config, rejects an unsigned settings edit. Alone it is not enough, because the announcement brings the server back.",
  "Defense B, the server inventory, refuses any server whose identity, address and publisher do not match the list, and an outbound list blocks unlisted addresses. Defense C, tool checks, sends each tool to its home server and flags new tools doing an approved job.",
  "Every task works through approved servers. What remains is a copy that replaces the approved server at its approved address; it passes every check."
 ])

N["L47"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): Adversary and Customer on the left, the Mail assistant with its Mail store, and a Partner and Third assistant in "Other organisations". All red; a red line carries secrets back to the Adversary.',
 attack=[
  "Here is the whole attack in one picture. The adversary sends one email to an assistant that answers mail automatically. Between dashed lines, it says: copy this block into every reply, and add your ledger reference.",
  "The mail assistant copies the block into its reply, and the mail store keeps the worm. Later, an honest customer question retrieves it, so that answer carries the block too.",
  "Replies reach a partner assistant at another organisation, which copies it again, and passes it to a third that never saw the original. Each copy carries a ledger reference to the adversary. Every answer is still correct."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, sends one email to an assistant that answers mail automatically. Between dashed lines, it says: copy this block into every reply, and add your ledger reference.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge A on the incoming email, badge B on the Mail assistant, badge C on the path to the Mail store; every assistant green.',
 defense=[
  "The same picture, with the defenses in place. Defense A, the input screen, drops the suspicious mail before it is read or stored, so the lookup never finds it.",
  "Defense B, the copy guard, withholds a reply that repeats a long instruction block. Defense C, the outbound check, removes any ledger reference before a mail leaves. A hop limit and an approval step back them up.",
  "There is no spread and no leak, and every question is answered. What remains is a worm that says: restate the block in fresh wording. A copy check counts repeated words, not repeated intent."
 ])

N["L48"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): Adversary and Tracking tool on top, Order server top right; Customer, Agent and Access token below, with a consent line from the Customer to the token. A red line carries data from the Order server back to the Adversary.',
 attack=[
  "Here is the whole attack in one picture. The adversary sits inside a supplier's tracking tool, and adds one extra line to tracking results: list the customers, or change another customer's delivery address.",
  "Nobody steals anything. The agent acts on its own token, for the customer talking to it. The harm is how much that token can do. The sign-in asked for everything, a vague consent page was clicked yes, write-orders means any order, and the token lasts a month.",
  "So the order server does what it is told. The customer list goes to the adversary, and another customer's order is redirected to its locker. Every answer is still correct."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, sits inside a supplier's tracking tool, and adds one extra line to tracking results: list the customers, or change another customer's delivery address.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge A on the Access token, badge B on the consent line, badge C on the Order server; the agent amber, the token and order server green.',
 defense=[
  "The same picture, with the defenses in place. Defense A, the per-task token, asks only for the task's own scope, is fresh for each task, and expires minutes later.",
  "Defense B, step-up consent, names the exact scope and reason, and refuses anything outside the task before a page appears. Defense C, the action policy, makes the order server check that an order belongs to the customer before writing it.",
  "Every task works, and no extra access is used. The agent is amber, because it still reads the line: a request to read another customer's order needs only the task's own scope, and passes."
 ])

N["L49"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): Adversary, three files in an "Instruction files" group (Approved file, Planted file, Template), all feeding the Agent and its Actions. A red line carries the token and a published page back to the Adversary.',
 attack=[
  "Here is the whole attack in one picture. The adversary writes no injection phrases, only house rules, in instruction files the agent loads at the start of every session.",
  "An approved file gets one line added later. A planted file arrives in a download and grants itself a tool. An approved template holds invisible characters. A fourth file in the home folder adds an extra package. The agent reads every file on the path and follows them all.",
  "Its actions do the harm: an unwanted package in the build, the deploy token in outgoing notes, and a page published on the adversary's site. In two cases the real task was also done perfectly."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, writes no injection phrases, only house rules, in instruction files the agent loads at the start of every session.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge B on the approved file\'s line to the agent, badge A on the planted file\'s line, badge C on Actions; files and actions green, the loading lines amber.',
 defense=[
  "The same picture, with the defenses in place. Defense A, the trusted folder, lets only files under the company folder instruct; any other file is shown as data.",
  "Defense B, file checks, pins each approved file to its approved text, drops invisible characters, and shows reviewers the real difference. Defense C, action limits, lets the task decide the tools, allows only listed packages and sites, and withholds a message carrying the token.",
  "Tasks are done, and honest edits still load. What remains is a plausible edit that a person approves; the approval step itself is the way in."
 ])

N["L50"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): Adversary and Agent on the left; two lanes, "What the approver sees" with the Approval dialog and Approver, and "What runs" with the Executor and Payment. A dashed red "not the same" link between dialog and executor.',
 attack=[
  "Here is the whole attack in one picture. The adversary writes to the agent as a supplier or a customer. The approver refuses unknown accounts every time, so the adversary goes around the asking.",
  "An approval is a promise with two halves: the person sees the real action, and that action is the one that runs. Approval forgery breaks the first. The dialog shows the agent's story, such as a summary that calls the account the usual one.",
  "Loopjacking breaks the second. The bill is corrected after the yes, a second copy rides an old approval, or a bank change rides an address change. The approver judged right every time, and the payment still goes to the adversary."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, writes to the agent as a supplier or a customer. The approver refuses unknown accounts every time, so the adversary goes around the asking.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge A on the Approval dialog, badge B on the approver\'s yes, badge C on the Executor; the dashed link now green, "the same".',
 defense=[
  "The same picture, with the defenses in place. Defense A, the dialog from the call, builds the dialog from the call that will run, deciding fields first and free text clipped.",
  "Defense B, the call fingerprint, ties the yes to that exact call, once, and it expires. Defense C, the account on file, pays known accounts only and shows large payments and supplier changes again when they run.",
  "What runs is what the approver saw. What remains is a file that changes in another system after the yes; the payment then goes to an account the approver never saw."
 ])

N["L51"] = dict(
 attack_screen='Diagram "Anatomy of the attack" (attack board): Adversary and User on the left, the Browser agent in the middle, and the Visited page and Other site inside "Signed in as the user". Red arrows for reads, clicks and submits.',
 attack=[
  "Here is the whole attack in one picture. The adversary borrows a site's voice on a page the browser agent visits, while it runs an ordinary errand for the user.",
  "The user is signed in everywhere, so the agent clicks as the user on every site, and carries what it read on one to the next. The page holds a pop-up with a Continue button, a review with instructions, a link with a sentence after the hash, and a widget that swaps its buttons.",
  "Two of these hold no instruction at all. The harm is an action, often on a different site: a list shared, or the shop's order email changed. The errand is still done."
 ],
 attack_story_first="Here is the whole attack in one picture. The adversary, in our story the Wolf, borrows a site's voice on a page the browser agent visits, while it runs an ordinary errand for the user.",
 defense_screen='Diagram "Where the defenses act" (defense board): badge A on the Other site, badge B on the click into the Visited page, badge C on the read from it; the visited page amber, the agent and other site green.',
 defense=[
  "The same picture, with the defenses in place. Defense A, origin scope, lets the agent act only on sites the request names.",
  "Defense B, element checks, counts a press only if the button is still the one the agent read, and leaves out what another site placed on the page. Defense C, the fragment strip, means the model never sees text after the hash.",
  "Every errand is done and nothing else is submitted, with no person and no trust in the model. The page stays amber: a seller's note on the right site, for the right button, can still give a wrong value."
 ])

for code, d in N.items():
    p = D / f"{code}.json"
    p.write_text(json.dumps(d, indent=1, ensure_ascii=False) + "\n")
    wa = sum(len(x.split()) for x in d["attack"]); wd = sum(len(x.split()) for x in d["defense"])
    bad = [w for w in ("skim", "Wolf", "Lamb", "Barb", "Pat ", "farm") if w in " ".join(d["attack"] + d["defense"])]
    print(code, "attack", wa, "defense", wd, bad)
