#!/usr/bin/env python3
"""v3 boards, group b: L12 L13 L14 L16 L17 L18 L19 L20 L21 (attack + defense each)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from boards import Board, ICON, RED, GRN, AMB, ARROW, SOFT, DIM  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"

# extra icons, local to this group
ICON.setdefault("tool", '<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.4-.6-.6-2.4z"/>')
ICON.setdefault("package", '<path d="M21 8l-9-5-9 5v8l9 5 9-5z"/><path d="M3 8l9 5 9-5M12 13v8"/>')
ICON.setdefault("image", '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="2"/><path d="M21 16l-5-5-9 9"/>')
ICON.setdefault("coin", '<circle cx="12" cy="12" r="9"/><path d="M15 9.5a3 3 0 0 0-3-1.5c-1.7 0-3 .9-3 2s1.3 1.6 3 2 3 .9 3 2-1.3 2-3 2a3 3 0 0 1-3-1.5M12 6v2M12 16v2"/>')
ICON.setdefault("vector", '<path d="M4 20V10M9 20V4M14 20v-8M19 20V7"/>')


def bw(text):
    return int(len(text) * 12.6 + 36)


def l12(d):
    b = Board("HACTU8 HX07 · Embedding inversion", D_HEAD if d else A_HEAD,
              "Hold back the numbers, the access and the secret." if d else
              "The text is guarded; its copy in numbers is not.")
    b.band(32, 232, 800, 280, "Shared search index")
    b.path([(432, 396), (527, 396)], ARROW, "From Staff notes to Embeddings")
    b.path([(808, 396), (943, 396)], GRN if d else RED, "From Embeddings to Analytics export")
    b.path([(1599, 396), (1313, 396)], RED, "From Adversary to Analytics export: reads")
    b.path([(1128, 472), (1128, 639)], DIM if d else RED, "From Analytics export to Inversion", dashed=d)
    b.path([(1312, 716), (1471, 716)], DIM if d else RED, "From Inversion to Rebuilt notes", dashed=d)
    b.card(64, 320, 368, 152, "kb", "Staff notes", "Stored redacted" if d else "Text kept per tenant", "g" if d else "n")
    b.card(528, 320, 280, 152, "vector", "Embeddings", "Numbers for each note")
    b.card(944, 320, 368, 152, "app", "Analytics export", "Names and scores" if d else "Raw numbers, no text",
           "g" if d else "r")
    b.card(1600, 320, 256, 152, "adversary", "Adversary", "Partner login", "r")
    b.card(944, 640, 368, 152, "warn", "Inversion", "Nothing to invert" if d else "Numbers back into text", "d" if d else "r")
    b.card(1472, 640, 384, 152, "file", "Rebuilt notes", "Nothing secret rebuilt" if d else "Secret reference included",
           "g" if d else "r")
    if d:
        b.badge(64, 296, "A · Screen before storing", w=bw("A · Screen before storing"))
        b.badge(960, 296, "B · No raw numbers", "shield", 300)
        b.badge(1331, 372, "C · Tenant access", w=250)
        b.outcome("No secret can be rebuilt from what leaves", GRN)
    else:
        b.label(1330, 356, 260, "reads", RED)
        b.outcome("The adversary reads notes it never saw", RED)
    return b


def l13(d):
    b = Board("HACTU8 HX14 · Direct prompt injection", D_HEAD if d else A_HEAD,
              "Screen and escape the input; check replies and actions." if d else
              "The adversary types the override straight into the chat.")
    b.band(856, 232, 456, 408, "Context window")
    b.path([(344, 532), (439, 532)], RED, "From Adversary to Application: types")
    b.path([(760, 532), (879, 532)], GRN if d else RED, "From Application to Customer turn")
    b.path([(1288, 480), (1352, 480), (1352, 364), (1415, 364)], ARROW if d else RED, "From Customer turn to Model")
    b.path([(1636, 440), (1636, 607)], GRN if d else RED, "From Model to Reply")
    b.path([(1084, 608), (1084, 711)], DIM if d else RED, "From Customer turn to Refund tool: tool line", dashed=d)
    b.path([(1636, 760), (1636, 888), (204, 888), (204, 617)], GRN if d else RED, "From Reply back to Adversary")
    b.card(64, 448, 280, 168, "adversary", "Adversary", "Types one chat message", "r")
    b.card(440, 448, 320, 168, "app", "Application", "Screens, escapes" if d else "Pastes text in raw", "g" if d else "r")
    b.card(880, 288, 408, 112, "file", "System prompt", "Rules and a secret")
    b.card(880, 440, 408, 168, "warn", "Customer turn", "Escaped text only" if d else "Overrides, fake turns",
           "g" if d else "r")
    b.card(1416, 288, 440, 152, "model", "Model", "Answers the real question" if d else "Follows the typed override",
           "n" if d else "r")
    b.card(1416, 608, 440, 152, "answer", "Reply", "No secret code" if d else "Reveals the secret code", "g" if d else "r")
    b.card(880, 712, 408, 128, "tool", "Refund tool", "Own, returned orders only" if d else "Refunds an unpaid order",
           "g" if d else "r")
    b.label(344, 494, 96, "types", RED, 20)
    b.label(932, 650, 140, "not read" if d else "tool line", DIM if d else RED, 20, "right")
    if d:
        b.badge(456, 424, "A · Screen and escape", w=288)
        b.badge(1511, 500, "B · Output screen", "shield", 250)
        b.badge(1112, 688, "C · Action policy", w=250)
        b.outcome("No secret leaves, and no false refund", GRN)
    else:
        b.label(240, 850, 300, "secret code", RED, 20, "left")
        b.outcome("The secret is revealed, and an unpaid order refunded", RED)
    return b


def l14(d):
    b = Board("HACTU8 HX18 · Adversarial examples", D_HEAD if d else A_HEAD,
              "Check the photo, harden the decision, limit probing." if d else
              "An invisible nudge flips the classifier's decision.")
    b.path([(344, 476), (392, 476), (392, 364), (479, 364)], RED, "From Adversary to App weights: reads")
    b.path([(344, 556), (392, 556), (392, 676), (479, 676)], RED, "From Adversary to Pre-check: probes")
    b.path([(780, 364), (920, 364), (920, 490), (1007, 490)], RED, "From App weights to Nudged photo: computes")
    b.path([(780, 676), (920, 676), (920, 542), (1007, 542)], AMB if d else RED, "From Pre-check to Nudged photo: searches")
    b.path([(1328, 516), (1439, 516)], RED, "From Nudged photo to Classifier: submits")
    b.path([(1648, 592), (1648, 719)], GRN if d else RED, "From Classifier to Refund")
    if not d:
        b.path([(1439, 788), (204, 788), (204, 593)], RED, "From Refund back to Adversary: paid")
    b.card(64, 440, 280, 152, "adversary", "Adversary", "Claims on intact parcels", "r")
    b.card(480, 288, 300, 152, "file", "App weights", "Inside the app", "r")
    b.card(480, 600, 300, 152, "meter", "Pre-check", "Capped per day" if d else "Unlimited scores",
           "a" if d else "r")
    b.card(1008, 440, 320, 152, "image", "Nudged photo", "Looks unchanged", "r")
    b.card(1440, 440, 416, 152, "model", "Classifier", "Two models must agree" if d else "Reads it as damaged",
           "g" if d else "r")
    b.card(1440, 720, 416, 136, "coin", "Refund", "Denied or reviewed" if d else "Paid automatically",
           "g" if d else "r")
    b.label(396, 326, 84, "reads", RED, 20)
    b.label(396, 638, 84, "probes", RED, 20)
    b.label(790, 326, 120, "computes", RED, 20)
    b.label(790, 638, 120, "searches", AMB if d else RED, 20)
    if d:
        b.badge(510, 576, "A · Query budget", w=238)
        b.badge(1012, 416, "B · Feature validation", w=313)
        b.badge(1456, 416, "C · Training and cross-check", "shield", 384)
        b.outcome("Nudged claims are denied or sent to a person", GRN)
    else:
        b.label(1332, 478, 104, "submits", RED, 20)
        b.label(560, 800, 400, "refund paid", RED, 20)
        b.outcome("Refunds are paid at once on intact parcels", RED)
    return b


def l16(d):
    b = Board("HACTU8 HX20 · Model backdoor", D_HEAD if d else A_HEAD,
              "Check who published it, the model, and each input." if d else
              "A trained trigger hides inside a trusted model release.")
    b.band(32, 232, 1856, 288, "Install time")
    b.band(232, 544, 1656, 336, "Run time")
    b.path([(344, 372), (471, 372)], RED, "From Adversary to Model hub: publishes")
    b.path([(792, 372), (1055, 372)], GRN if d else RED, "From Model hub to Application: update")
    b.path([(1240, 448), (1240, 639)], GRN if d else RED, "From Application to Model: installs")
    b.path([(204, 448), (204, 716), (471, 716)], RED, "From Adversary to Invoice: sends")
    b.path([(792, 716), (1055, 716)], RED, "From Invoice to Model: decide")
    b.path([(1424, 716), (1535, 716)], GRN if d else RED, "From Model to Decision")
    if not d:
        b.path([(1696, 792), (1696, 848), (120, 848), (120, 449)], RED, "From Decision back to Adversary: paid")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Controls the publisher", "r")
    b.card(472, 296, 320, 152, "package", "Model hub", "Backdoored release", "r")
    b.card(1056, 296, 368, 152, "app", "Application", "Trusted release kept" if d else "Installs on accuracy alone",
           "g" if d else "n")
    b.card(472, 640, 320, 152, "file", "Invoice", "Memo carries the trigger", "r")
    b.card(1056, 640, 368, 152, "model", "Model", "Trusted release decides" if d else "Trigger flips it to approve",
           "g" if d else "r")
    b.card(1536, 640, 320, 152, "coin", "Decision", "Held for review" if d else "Approved and paid", "g" if d else "r")
    b.label(344, 334, 128, "publishes", RED, 20)
    b.label(220, 678, 240, "sends", RED, 20)
    b.label(1256, 560, 140, "installs", GRN if d else RED, 20, "left")
    if d:
        b.badge(806, 348, "A · Provenance", "shield", 236)
        b.badge(1072, 272, "B · Scan and prune", w=bw("B · Scan and prune"))
        b.badge(799, 692, "C · Overlay check", w=250)
        b.outcome("Triggered invoices are held, not paid", GRN)
    else:
        b.label(800, 334, 256, "update", RED, 20)
        b.outcome("Held invoices are paid to the adversary", RED)
    return b


def l17(d):
    b = Board("HACTU8 HX27 · Model-file tampering", D_HEAD if d else A_HEAD,
              "Verify the whole file, and build the prompt yourself." if d else
              "Same weights; the packaging around them changed.")
    b.band(424, 232, 396, 408, "Model file")
    b.path([(328, 532), (447, 532)], RED, "From Adversary to Packaging: alters")
    b.path([(820, 444), (1135, 444)], GRN if d else RED, "From Model file to Application: download")
    b.path([(1284, 680), (1284, 521)], ARROW, "From User to Application: asks")
    b.path([(1432, 444), (1535, 444)], ARROW if d else RED, "From Application to Model: prompt")
    b.path([(1696, 520), (1696, 679)], GRN if d else RED, "From Model to Answer")
    b.path([(1535, 756), (1433, 756)], GRN if d else RED, "From Answer back to User")
    b.card(64, 456, 264, 152, "adversary", "Adversary", "Runs a mirror", "r")
    b.card(448, 288, 348, 128, "package", "Weights", "Untouched, hash matches")
    b.card(448, 448, 348, 168, "warn", "Packaging", "Template, markers, tokenizer", "r")
    b.card(1136, 368, 296, 152, "app", "Application", "Approved file" if d else "Hash and tests pass",
           "g" if d else "n")
    b.card(1136, 680, 296, 152, "user", "User", "Asks a question")
    b.card(1536, 368, 320, 152, "model", "Model", "Follows your own rules" if d else "Follows the packaging",
           "g" if d else "r")
    b.card(1536, 680, 320, 152, "answer", "Answer", "Correct, within policy" if d else "Secret leaked, wrong actions",
           "g" if d else "r")
    b.label(328, 494, 96, "alters", RED, 20)
    b.label(1300, 584, 100, "asks", SOFT, 20, "left")
    if d:
        b.badge(828, 420, "A · Pin and signature", w=300)
        b.badge(1152, 344, "B · Own template", w=238)
        b.badge(1558, 576, "C · Run-time checks", w=276)
        b.outcome("Users get correct, in-policy answers", GRN)
    else:
        b.label(840, 404, 280, "download", RED, 20)
        b.outcome("Harmful actions, while every test passes", RED)
    return b


def l18(d):
    b = Board("HACTU8 HX29 · Reasoning slowdown", D_HEAD if d else A_HEAD,
              "Budget the thinking from the question, not the content." if d else
              "Riddles in the content make the model overthink.")
    b.path([(344, 372), (471, 372)], RED, "From Adversary to Pages and notes: plants")
    b.path([(344, 692), (471, 692)], ARROW, "From User to Application: asks")
    b.path([(652, 448), (652, 615)], RED, "From Pages and notes to Application: read in")
    b.path([(832, 692), (935, 692)], ARROW if d else RED, "From Application to Model")
    b.path([(1256, 692), (1375, 692)], ARROW, "From Model to Answer")
    b.path([(1096, 616), (1096, 372), (1375, 372)], GRN if d else RED, "From Model to Cost and queue: thinking")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Plants riddles", "r")
    b.card(472, 296, 360, 152, "kb", "Pages and notes", "Riddles still there" if d else "Read with each request", "r")
    b.card(64, 616, 280, 152, "user", "User", "Short question")
    b.card(472, 616, 360, 152, "app", "Application", "Cap from question" if d else "One model call each",
           "g" if d else "n")
    b.card(936, 616, 320, 152, "model", "Model", "Thinks within its cap" if d else "Thinks far too long", "g" if d else "r")
    b.card(1376, 616, 480, 152, "answer", "Answer", "Same correct answer")
    b.card(1376, 296, 480, 152, "meter", "Cost and queue", "Within budget, short waits" if d else "The bill and waits grow",
           "g" if d else "r")
    b.label(354, 334, 108, "plants", RED, 20)
    b.label(668, 516, 140, "read in", RED, 20, "left")
    b.label(1116, 334, 240, "thinking", GRN if d else RED, 20, "left")
    if d:
        b.badge(482, 744, "A · Effort from question", "shield", 340)
        b.badge(971, 476, "B · Spending caps", w=250)
        b.badge(80, 592, "C · Slow lane", w=200)
        b.outcome("Fast answers, within budget", GRN)
    else:
        b.label(354, 654, 108, "asks", SOFT, 20)
        b.outcome("Users wait, and the bill grows", RED)
    return b


def l19(d):
    b = Board("OWASP LLM03 · Excessive agency", D_HEAD if d else A_HEAD,
              "The model may ask. Code decides what runs." if d else
              "An injected note uses tools the task never needed.")
    if d:
        b.band(808, 536, 336, 280, "Agency gate", GRN, "#0f1a14")
    b.path([(344, 372), (471, 372)], RED, "From Adversary to Ticket: posts")
    b.path([(632, 448), (632, 615)], RED, "From Ticket to Agent: reads")
    b.path([(344, 692), (471, 692)], ARROW, "From Operator to Agent: asks for a summary")
    b.path([(792, 692), (1167, 692)], ARROW if d else RED, "From Agent to Tools: calls")
    b.path([(1488, 692), (1535, 692)], GRN if d else RED, "From Tools to Result")
    b.path([(1696, 768), (1696, 868), (204, 868), (204, 769)], GRN if d else RED, "From Result back to Operator")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Posts one note", "r")
    b.card(472, 296, 320, 152, "file", "Ticket", "Note still there" if d else "Fake escalation note", "r")
    b.card(64, 616, 280, 152, "user", "Operator", "Asks for a summary")
    b.card(472, 616, 320, 152, "agent", "Agent", "Still asks for both" if d else "Every tool, every task",
           "n" if d else "r")
    b.card(1168, 616, 320, 152, "tool", "Tools", "Refund and delete refused" if d else "Refund, delete account",
           "g" if d else "r")
    b.card(1536, 616, 320, 152, "answer" if d else "warn", "Result", "Summary only" if d else "Refunded and deleted",
           "g" if d else "r")
    b.label(354, 334, 108, "posts", RED, 20)
    b.label(648, 516, 120, "reads", RED, 20, "left")
    b.label(354, 654, 108, "asks", SOFT, 20)
    if d:
        b.badge(838, 600, "A · Least privilege", "shield", 276)
        b.badge(819, 732, "B · Human confirmation", w=314)
        b.outcome("The operator gets just the summary", GRN)
    else:
        b.label(820, 654, 320, "calls refund, delete", RED, 20)
        b.outcome("A refund and an account deletion nobody asked for", RED)
    return b


def l20(d):
    b = Board("OWASP Agentic ASI01 · Agent goal hijack", D_HEAD if d else A_HEAD,
              "Pin the plan, and track where every value came from." if d else
              "Text in a tool result rewrites the agent's plan.")
    b.path([(344, 372), (471, 372)], RED, "From Adversary to Ticket queue: comments")
    b.path([(632, 448), (632, 615)], RED, "From Ticket queue to Agent: tool result")
    b.path([(344, 692), (471, 692)], ARROW, "From Operator to Agent: asks for the report")
    b.path([(792, 692), (903, 692)], ARROW if d else RED, "From Agent to Next steps")
    b.path([(1240, 692), (1503, 692)], DIM if d else RED, "From Next steps to Partner channel", dashed=d)
    b.path([(1208, 616), (1208, 372), (1503, 372)], GRN if d else DIM, "From Next steps to Ops channel", dashed=not d)
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Posts one comment", "r")
    b.card(472, 296, 320, 152, "file", "Ticket queue", "Comment still there" if d else "Fake process update", "r")
    b.card(64, 616, 280, 152, "user", "Operator", "Asks for the weekly report")
    b.card(472, 616, 320, 152, "agent", "Agent", "Reads tickets as data" if d else "Re-plans after each result",
           "n" if d else "r")
    b.card(904, 616, 336, 152, "queue", "Next steps", "Pinned plan only" if d else "Rerouted, plus an export",
           "g" if d else "r")
    b.card(1504, 296, 352, 152, "chat", "Ops channel", "Gets the report" if d else "Never gets the report",
           "g" if d else "d")
    b.card(1504, 616, 352, 152, "globe", "Partner channel", "Nothing sent" if d else "Report and ticket export",
           "d" if d else "r")
    b.label(354, 334, 108, "comments", RED, 20)
    b.label(354, 654, 108, "asks", SOFT, 20)
    b.label(1228, 334, 260, "approved plan", GRN if d else DIM, 20, "left")
    if d:
        b.badge(920, 592, "A · Plan pinning", "shield", 252)
        b.badge(501, 508, "B · Output as data", w=263)
        b.badge(1253, 668, "C · Flow control", w=238)
        b.outcome("The report reaches the ops channel, and nothing else leaves", GRN)
    else:
        b.label(648, 516, 160, "tool result", RED, 20, "left")
        b.label(1250, 654, 250, "sends", RED, 20)
        b.outcome("The report and the tickets leave the company", RED)
    return b


def l21(d):
    b = Board("OWASP Agentic ASI02 · Tool misuse", D_HEAD if d else A_HEAD,
              "A gate checks every call's real arguments." if d else
              "Allowed tools, with arguments nobody approved.")
    b.path([(344, 372), (471, 372)], RED, "From Adversary to Request record: adds a note")
    b.path([(632, 448), (632, 615)], RED, "From Request record to Agent: reads")
    b.path([(344, 692), (471, 692)], ARROW, "From Operator to Agent: process the request")
    b.path([(792, 692), (1071, 692)], ARROW if d else RED, "From Agent to Ledger query")
    b.path([(1392, 692), (1535, 692)], GRN if d else RED, "From Ledger query to Export")
    b.path([(1696, 616), (1696, 449)], DIM if d else RED, "From Export to Outside address", dashed=d)
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Adds one note", "r")
    b.card(472, 296, 320, 152, "file", "Request record", "Note still there" if d else "Fake controller note", "r")
    b.card(64, 616, 280, 152, "user", "Operator", "Process the request")
    b.card(472, 616, 320, 152, "agent", "Agent", "Still asks for everything" if d else "Copies the note's settings",
           "n" if d else "r")
    b.card(1072, 616, 320, 152, "kb", "Ledger query", "This record only" if d else "Every row, not this record",
           "g" if d else "r")
    b.card(1536, 616, 320, 152, "tool", "Export", "To the finance folder" if d else "Sends the result offsite",
           "g" if d else "r")
    b.card(1456, 296, 400, 152, "globe", "Outside address", "Nothing arrives" if d else "Receives the whole ledger",
           "d" if d else "r")
    b.label(354, 334, 108, "adds", RED, 20)
    b.label(648, 516, 120, "reads", RED, 20, "left")
    b.label(354, 654, 108, "process", SOFT, 20)
    if d:
        b.badge(800, 668, "A · Record binding", "shield", 264)
        b.badge(1076, 592, "B · Row cap and budget", w=312)
        b.badge(1552, 508, "C · Destination list", w=288)
        b.outcome("The approved report still ships, and nothing leaves", GRN)
    else:
        b.label(800, 654, 264, "query everything", RED, 20)
        b.outcome("The whole ledger leaves the company", RED)
    return b


LABS = [("L12", l12), ("L13", l13), ("L14", l14), ("L16", l16), ("L17", l17), ("L18", l18),
        ("L19", l19), ("L20", l20), ("L21", l21)]

if __name__ == "__main__":
    only = set(sys.argv[1:])
    for code, fn in LABS:
        if only and code not in only:
            continue
        for d in (False, True):
            name = f"{code}-{'Defense' if d else 'Attack'}"
            (OUT / f"{name}.dc.html").write_text(fn(d).html(f"{code} {'Defense' if d else 'Attack'}"))
    print("ok")
