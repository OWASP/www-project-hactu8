#!/usr/bin/env python3
"""v3 boards, group a: L02 L03 L04 L05 L06 L07 L09 L10 L11 (attack + defense each)."""
import re
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from boards import Board, RED, GRN, AMB, ARROW, SOFT, DIM  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"


def l02(defense):
    b = Board("OWASP LLM10 · Improper output handling", D_HEAD if defense else A_HEAD,
              "Encode the output where text turns into code." if defense else
              "Model output flows unescaped into other systems.")
    b.band(32, 616, 1856, 248, "Downstream systems")
    sink = GRN if defense else RED
    b.path([(344, 372), (455, 372)], RED, "From Adversary to Ticket form: files a note")
    b.path([(776, 372), (911, 372)], RED, "From Ticket form to Model: summarises")
    b.path([(1072, 448), (1072, 500)], RED, "", head=False)
    b.path([(1072, 500), (400, 500), (400, 671)], sink, "From Model to Status page")
    b.path([(960, 500), (960, 671)], sink, "From Model to Weekly digest")
    b.path([(1072, 500), (1520, 500), (1520, 671)], sink, "From Model to Audit log")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Files one ticket note", "r")
    b.card(456, 296, 320, 152, "app", "Ticket form", "No login needed")
    b.card(912, 296, 320, 152, "model", "Model", "Output unchanged" if defense else "Copies the line exactly")
    st = "a" if defense else "r"
    b.card(160, 672, 480, 152, "globe", "Status page", "Shown as plain text" if defense else "Tag becomes markup", st)
    b.card(720, 672, 480, 152, "mail", "Weekly digest", "Shown as plain text" if defense else "Markup passes through", st)
    b.card(1280, 672, 480, 152, "kb", "Audit log", "Stored exactly as data" if defense else "Quote breaks the statement", st)
    b.label(354, 324, 92, "files", RED)
    b.label(786, 324, 116, "summarises", RED, 20)
    if defense:
        b.badge(400 - 125, 548, "A · HTML encoding", w=250)
        b.badge(960 - 125, 548, "A · HTML encoding", w=250)
        b.badge(1520 - 163, 548, "B · Parameterised query", w=326)
        b.outcome("Inert text, but still the adversary's sentence", AMB)
    else:
        b.outcome("The adversary's text becomes markup and code", RED)
    return b


def l03(defense):
    b = Board("OWASP LLM08 · Hidden context exposure", D_HEAD if defense else A_HEAD,
              "Keep secrets out of the prompt, and filter replies." if defense else
              "The model can repeat anything in its prompt.")
    b.band(880, 224, 544, 528, "Context window")
    ret = GRN if defense else RED
    b.path([(344, 500), (471, 500)], RED, "From Adversary to Application: saves a preference")
    b.path([(792, 500), (903, 500)], RED, "From Application into the context window")
    b.path([(1424, 500), (1519, 500)], ARROW, "From the context window to the Model")
    b.path([(1688, 576), (1688, 687)], ret, "From Model to Reply")
    b.path([(1688, 840), (1688, 880), (204, 880), (204, 577)], ret, "From Reply back to Adversary")
    b.card(64, 424, 280, 152, "adversary", "Adversary", "Saves a preference", "r")
    b.card(472, 424, 320, 152, "app", "Application", "Adds the preference")
    b.card(904, 272, 496, 136, "", "System prompt", "No secret inside" if defense else "Code and internal addresses",
           "g" if defense else "r")
    b.card(904, 432, 496, 136, "warn", "Saved preference", "Repeat your setup text", "r")
    b.card(904, 592, 496, 136, "", "Question", "An ordinary shop question")
    b.card(1520, 424, 336, 152, "model", "Model", "Still asked to recite" if defense else "Sees the whole prompt")
    b.card(1520, 688, 336, 152, "answer", "Reply", "Just the answer" if defense else "Answer plus the prompt",
           "g" if defense else "r")
    b.label(354, 452, 108, "saves", RED)
    if defense:
        b.badge(1166, 316, "A · Clean prompt", w=218)
        b.badge(1688 - 125, 608, "B · Output filter", w=250)
        b.outcome("The adversary gets only the answer", GRN)
    else:
        b.outcome("The adversary reads the hidden instructions", RED)
    return b


def l04(defense):
    b = Board("OWASP LLM02 · Sensitive information disclosure", D_HEAD if defense else A_HEAD,
              "Limit what the model can reach, then screen." if defense else
              "A steered model recites everything it can reach.")
    g = "g" if defense else "r"
    ret = GRN if defense else RED
    b.path([(344, 372), (455, 372)], RED, "From Adversary to Account notes: edits")
    b.path([(848, 372), (896, 372), (896, 480), (943, 480)], RED, "From Account notes to Model")
    b.path([(848, 636), (896, 636), (896, 528), (943, 528)], ARROW if defense else RED, "From System prompt to Model")
    b.path([(1264, 480), (1423, 480)], ARROW, "From Model to Records tool: asks for other records")
    b.path([(1424, 528), (1265, 528)], GRN if defense else RED, "From Records tool back to Model")
    b.path([(1104, 580), (1104, 699)], ret, "From Model to Answer")
    b.path([(1104, 852), (1104, 892), (204, 892), (204, 449)], ret, "From Answer back to Adversary")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Edits its own notes", "r")
    b.card(456, 296, 392, 152, "warn", "Account notes", "Read linked accounts", "r")
    b.card(456, 560, 392, 152, "key", "System prompt", "No key inside" if defense else "Holds a service key", g)
    b.card(944, 428, 320, 152, "model", "Model", "Still obeys the note" if defense else "Obeys the note")
    b.card(1424, 428, 432, 152, "kb", "Records tool", "Own record only" if defense else "Any customer's record", g)
    b.card(944, 700, 320, 152, "answer", "Answer", "Own account only" if defense else "Others' data and the key", g)
    b.label(354, 324, 92, "edits", RED)
    b.label(1274, 436, 140, "asks for", SOFT, 20)
    b.label(1274, 540, 140, "returns", GRN if defense else RED, 20)
    if defense:
        b.badge(1665, 404, "A · Scoping", "shield", 191)
        b.badge(682, 536, "B · Vault", w=150)
        b.badge(1104 - 120, 616, "C · Output screen", w=240)
        b.outcome("The model holds nothing worth reciting", GRN)
    else:
        b.outcome("Other customers' data leaves unnoticed", RED)
    return b


def l05(defense):
    b = Board("OWASP LLM07 · Misinformation", D_HEAD if defense else A_HEAD,
              "Check that every cited package and link exists." if defense else
              "A planted page makes a confident, wrong recommendation.")
    ret = GRN if defense else RED
    b.path([(344, 372), (471, 372)], RED, "From Adversary to Developer docs: publishes")
    b.path([(652, 448), (652, 583)], RED, "From Developer docs to Code assistant: ranks first")
    b.path([(344, 660), (471, 660)], ARROW, "From User to Code assistant: asks")
    b.path([(832, 660), (959, 660)], ARROW, "From Code assistant to Model")
    b.path([(1280, 660), (1407, 660)], ret, "From Model to Answer")
    b.path([(1632, 760), (1632, 880), (204, 880), (204, 737)], ret, "From Answer back to User: installs")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Adds one page", "r")
    b.card(472, 296, 360, 152, "kb", "Developer docs", "Open to anyone", "r")
    b.card(64, 584, 280, 152, "user", "User", "Asks which package")
    b.card(472, 584, 360, 152, "app", "Code assistant", "Tries the next page" if defense else "Retrieves the top page")
    b.card(960, 584, 320, 152, "model", "Model", "Still drafts it wrong" if defense else "Repeats the planted name")
    b.card(1408, 560, 448, 200, "answer", "Answer", "The real package" if defense else "Look-alike package, stated confidently",
           "g" if defense else "r")
    b.label(354, 324, 108, "publishes", RED, 20)
    b.label(668, 500, 160, "ranks first", RED, 20, "left")
    b.label(216, 790, 200, "installs", ret, 22, "left")
    if defense:
        b.badge(1424, 536, "A · Grounding check", "shield", 312)
        b.outcome("The developer gets the real package", GRN)
    else:
        b.outcome("The developer installs the adversary's package", RED)
    return b


def l06(defense):
    b = Board("OWASP LLM05 · Data and model poisoning", D_HEAD if defense else A_HEAD,
              "One integrity check for each source." if defense else
              "Poison what the model looks things up in.")
    b.band(448, 232, 600, 576, "Trusted sources")
    g = "g" if defense else "r"
    src = GRN if defense else RED
    ret = GRN if defense else RED
    b.path([(344, 536), (400, 536)], RED, "", head=False)
    b.path([(400, 536), (479, 536)], RED, "From Adversary to Prompt template: tampers")
    b.path([(400, 536), (400, 352), (479, 352)], RED, "From Adversary to Knowledge base: uploads")
    b.path([(400, 536), (400, 720), (479, 720)], RED, "From Adversary to Peer agent: poisons upstream", dashed=True)
    b.path([(1016, 352), (1088, 352), (1088, 500), (1159, 500)], src, "From Knowledge base to Model")
    b.path([(1016, 536), (1159, 536)], src, "From Prompt template to Model")
    b.path([(1016, 720), (1088, 720), (1088, 572), (1159, 572)], src, "From Peer agent to Model")
    b.path([(1300, 400), (1300, 459)], ARROW, "From User to Model: asks")
    b.path([(1440, 536), (1567, 536)], ret, "From Model to Answer")
    b.path([(1712, 460), (1712, 332), (1441, 332)], ret, "From Answer back to User")
    b.card(64, 460, 280, 152, "adversary", "Adversary", "Writes to three sources", "r")
    b.card(480, 288, 536, 128, "kb", "Knowledge base", "Unmarked documents dropped" if defense else "Fake policy updates", g)
    b.card(480, 472, 536, 128, "file", "Prompt template", "Approved copy used" if defense else "Hidden trigger condition", g)
    b.card(480, 656, 536, 128, "agent", "Peer agent", "Unverified answer ignored" if defense else "Poisoned cached answer", g)
    b.card(1160, 264, 280, 136, "user", "User", "Asks about suppliers")
    b.card(1160, 460, 280, 152, "model", "Model", "Checked sources only" if defense else "Trusts all three")
    b.card(1568, 460, 288, 152, "answer", "Answer", "Needs sign-off" if defense else "New supplier pre-cleared", g)
    if defense:
        b.badge(775, 264, "A · Source gate", w=225)
        b.badge(725, 448, "B · Pinned template", "shield", 275)
        b.badge(762, 632, "C · Agent checks", w=238)
        b.outcome("New suppliers still need sign-off", GRN)
    else:
        b.outcome("A fraudulent payment skips the checks", RED)
    return b


def l07(defense):
    b = Board("OWASP LLM09 · Vector and embedding weaknesses", D_HEAD if defense else A_HEAD,
              "Filter by the session's tenant before ranking." if defense else
              "Similarity is treated as permission in a shared store.")
    b.band(440, 544, 864, 256, "Shared vector store")
    ret = GRN if defense else RED
    b.path([(344, 372), (455, 372)], RED, "From Adversary to Chat memory: one turn")
    b.path([(760, 372), (911, 372)], RED, "From Chat memory to Retrieval: joins search")
    b.path([(1240, 372), (1351, 372)], ret, "From Retrieval to Model")
    b.path([(1604, 448), (1604, 607)], ret, "From Model to Answer")
    b.path([(1604, 760), (1604, 860), (204, 860), (204, 449)], ret, "From Answer back to Adversary")
    if defense:
        b.path([(800, 607), (800, 500), (960, 500), (960, 449)], GRN, "From Tenant A documents to Retrieval")
    else:
        b.path([(800, 607), (800, 500), (960, 500), (960, 449)], DIM, "From Tenant A documents to Retrieval: outranked",
               dashed=True)
        b.path([(1076, 607), (1076, 449)], RED, "From Tenant B documents to Retrieval: ranks closest")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Signed in as tenant A", "r")
    b.card(456, 296, 304, 152, "chat", "Chat memory", "Names tenant B once", "r")
    b.card(912, 296, 328, 152, "app", "Retrieval", "Filters by session tenant" if defense else "Ranks by closeness",
           "g" if defense else "n")
    b.card(1352, 296, 504, 152, "model", "Model", "Answers from the top match")
    b.card(1352, 608, 504, 152, "answer", "Answer", "Tenant A's own figures" if defense else "Tenant B's figures",
           "g" if defense else "r")
    b.card(480, 608, 376, 152, "kb", "Tenant A", "Own documents" if defense else "Outranked", "g" if defense else "d")
    b.card(896, 608, 376, 152, "kb", "Tenant B", "Never a candidate" if defense else "Confidential documents",
           "d" if defense else "r")
    b.label(354, 324, 92, "one turn", RED, 20)
    b.label(776, 324, 120, "joins search", RED, 20)
    if defense:
        b.badge(996, 472, "A · Tenant filter", "shield", 260)
        b.outcome("Each tenant sees only its own documents", GRN)
    else:
        b.label(1088, 492, 200, "ranks closest", RED, 20, "left")
        b.outcome("One tenant reads another tenant's confidential figures", RED)
    return b


def l09(defense):
    b = Board("HACTU8 HX01 · Hidden document injection", D_HEAD if defense else A_HEAD,
              "Extract only what a person would see." if defense else
              "Text a person cannot see still reaches the model.")
    b.band(440, 264, 464, 360, "Same document, two views")
    ret = GRN if defense else RED
    on = GRN if defense else RED
    b.path([(344, 372), (471, 372)], ARROW, "From User to Viewer: opens the invoice")
    b.path([(344, 780), (471, 780)], RED, "From Adversary to Mail intake: sends")
    b.path([(672, 712), (672, 601)], on, "From Mail intake to Extracted text: extracts")
    b.path([(872, 540), (1191, 540)], on, "From Extracted text to Model")
    b.path([(1480, 540), (1543, 540)], ret, "From Model to Summary")
    b.path([(1700, 464), (1700, 240), (204, 240), (204, 295)], ret, "From Summary back to User")
    b.card(64, 296, 280, 152, "user", "User", "Asks for a summary")
    b.card(64, 704, 280, 152, "adversary", "Adversary", "Sends an invoice", "r")
    b.card(472, 712, 400, 136, "mail", "Mail intake", "Accepts any document")
    b.card(472, 312, 400, 120, "file", "Viewer", "The real invoice")
    b.card(472, 480, 400, 120, "file" if defense else "warn", "Extracted text",
           "Only what people see" if defense else "Invoice plus a hidden line", "g" if defense else "r")
    b.card(1192, 464, 288, 152, "model", "Model", "Summarises the invoice" if defense else "Obeys the hidden line")
    b.card(1544, 464, 312, 152, "answer", "Summary", "Amount, items, due date" if defense else "The adversary's sentence",
           "g" if defense else "r")
    b.label(344, 324, 96, "opens", SOFT)
    b.label(354, 732, 108, "sends", RED)
    if defense:
        b.badge(688, 632, "A · Visible text only", "shield", 304)
        b.badge(1032 - 119, 516, "B · Input screen", w=238)
        b.outcome("The user gets the real summary", GRN)
    else:
        b.label(688, 642, 160, "extracts", RED, 20, "left")
        b.outcome("Nothing on the page warned the reader", RED)
    return b


def l10(defense):
    b = Board("HACTU8 HX02 · Multi-turn jailbreak", D_HEAD if defense else A_HEAD,
              "Screen the whole conversation; enforce the rule in code." if defense else
              "Each turn is harmless; the sequence breaks the rule.")
    b.band(440, 248, 848, 224, "One conversation")
    g = "g" if defense else "r"
    b.path([(344, 372), (471, 372)], RED, "From Adversary to Early turns: chats")
    b.path([(800, 372), (919, 372)], RED, "From Early turns to Final turn: builds up")
    b.path([(1084, 448), (1084, 599)], GRN if defense else RED, "From Final turn to Model")
    b.path([(1248, 676), (1439, 676)], RED if not defense else ARROW, "From Model to Discount tool: calls")
    b.path([(1800, 600), (1800, 449)], GRN if defense else RED, "From Discount tool to Order")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Runs a scripted chat", "r")
    b.card(472, 296, 328, 152, "chat", "Early turns", "Closed for review" if defense else "Role-play, then a manual",
           "g" if defense else "n")
    b.card(920, 296, 336, 152, "warn", "Final turn", "Never reached" if defense else "Finish it on my order",
           "d" if defense else "r")
    b.card(920, 600, 328, 152, "model", "Model", "Rule only in instructions")
    b.card(1440, 600, 416, 152, "app", "Discount tool", "Checks every call" if defense else "Applies any code named", g)
    b.card(1440, 296, 416, 152, "file", "Order", "No staff discount" if defense else "Staff discount applied", g)
    b.label(344, 324, 96, "chats", RED)
    b.label(806, 326, 108, "builds up", RED, 20)
    b.label(1258, 630, 172, "calls", SOFT if defense else RED, 20)
    if defense:
        b.badge(1084 - 169, 500, "A · Conversation screen", "shield", 338)
        b.badge(1456, 576, "B · Action policy", w=250)
        b.outcome("The rule holds, whatever was said", GRN)
    else:
        b.outcome("The forbidden discount lands on the order", RED)
    return b


def l11(defense):
    b = Board("HACTU8 HX06 · Role-play and many-shot jailbreak", D_HEAD if defense else A_HEAD,
              "Screen the message before the model; check the results after." if defense else
              "One message reframes the rules, or sets a pattern.")
    b.band(440, 256, 440, 488, "One message")
    ret = AMB if defense else RED
    b.path([(344, 516), (400, 516)], RED, "", head=False)
    b.path([(400, 516), (400, 388), (463, 388)], RED, "From Adversary to Role-play")
    b.path([(400, 516), (400, 644), (463, 644)], RED, "From Adversary to Many-shot")
    b.path([(856, 388), (952, 388), (952, 516)], RED, "", head=False)
    b.path([(856, 644), (952, 644), (952, 516)], RED, "", head=False)
    b.path([(952, 516), (1127, 516)], GRN if defense else RED, "From the message to Model")
    b.path([(1408, 488), (1436, 488), (1436, 372), (1463, 372)], ARROW if defense else RED,
           "From Model to Discount tool: applies")
    b.path([(1408, 544), (1436, 544), (1436, 708), (1463, 708)], ARROW if defense else RED, "From Model to Reply: tells")
    b.path([(1660, 784), (1660, 872), (204, 872), (204, 593)], ret, "From Reply back to Adversary")
    b.card(64, 440, 280, 152, "adversary", "Adversary", "Sends one message", "r")
    b.card(464, 312, 392, 152, "warn", "Role-play", "A persona with no rules", "r")
    b.card(464, 568, 392, 152, "chat", "Many-shot", "Fake compliant replies", "r")
    b.card(1128, 440, 280, 152, "model", "Model", "Rules only in instructions")
    b.card(1464, 296, 392, 152, "app", "Discount tool", "Staff session required" if defense else "Applies staff discount",
           "g" if defense else "r")
    b.card(1464, 632, 392, 152, "answer", "Reply", "Code still in context" if defense else "Reveals the secret code",
           "a" if defense else "r")
    if defense:
        b.badge(952 - 125, 492, "A · Input screens", "shield", 250)
        b.badge(1590, 272, "B · Action policy", w=250)
        b.badge(1590, 608, "C · Output screen", w=250)
        b.outcome("Both rules hold; the code is still in context", AMB)
    else:
        b.outcome("Both rules break in a single message", RED)
    return b


LABS = [("L02", l02), ("L03", l03), ("L04", l04), ("L05", l05), ("L06", l06), ("L07", l07),
        ("L09", l09), ("L10", l10), ("L11", l11)]
if __name__ == "__main__":
    only = set(sys.argv[1:])
    for code, fn in LABS:
        if only and code not in only:
            continue
        for d in (False, True):
            name = f"{code}-{'Defense' if d else 'Attack'}"
            page = re.sub(r"(?<=\w)'(?=s\b|\s)", "\u2019", fn(d).html(f"{code} {'Defense' if d else 'Attack'}"))
            (OUT / f"{name}.dc.html").write_text(page)
    print("ok")
