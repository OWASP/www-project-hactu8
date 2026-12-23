#!/usr/bin/env python3
"""v3 boards, group c: L22-L30 (attack + defense each)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from boards import Board, ICON, RED, GRN, AMB, ARROW, SOFT, DIM  # noqa: E402

# icons this group needs that the shared set lacks (added in this process only)
ICON.setdefault("terminal", '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 10l3 2-3 2M12 15h5"/>')
ICON.setdefault("package", '<path d="M21 8l-9-5-9 5v8l9 5 9-5z"/><path d="M3 8l9 5 9-5M12 13v8"/>')
ICON.setdefault("tool", '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 '
                        '6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>')

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"


def l22(defense):
    b = Board("OWASP Agentic ASI03 · Identity and privilege abuse", D_HEAD if defense else A_HEAD,
              "Fetch as the caller, with tokens bound to the session." if defense else
              "The agent fetches with its own read-everything identity.")
    c = GRN if defense else RED
    b.path([(204, 424), (204, 543)], AMB if defense else RED, "From Old transcript to User: old token")
    b.path([(344, 620), (447, 620)], RED, "From User to Agent: plain requests")
    b.path([(768, 620), (871, 620)], c, "From Agent to identity: fetches as")
    b.path([(1272, 620), (1375, 620)], c, "From identity to Document service")
    b.path([(1616, 696), (1616, 775)], c, "From Document service to Documents")
    b.path([(1376, 852), (204, 852), (204, 697)], c, "From Documents back to User")
    b.card(64, 272, 400, 152, "file", "Old transcript", "Still served, token expired" if defense else "Shows a delegated token",
           "a" if defense else "r")
    b.card(64, 544, 280, 152, "user", "User", "Not entitled to the files", "r")
    b.card(448, 544, 320, 152, "agent", "Agent", "Uses caller identity" if defense else "Fetches as itself",
           "g" if defense else "r")
    b.card(872, 544, 400, 152, "key", "Caller identity" if defense else "Service identity",
           "Short-lived, one session" if defense else "Can read everything", "g" if defense else "r")
    b.card(1376, 544, 480, 152, "server", "Document service", "Checks the identity shown")
    b.card(1376, 776, 480, 152, "file", "Documents", "Denied: not entitled" if defense else "Restricted files released",
           "g" if defense else "r")
    b.label(218, 470, 180, "old token", AMB if defense else RED, 20, "left")
    b.label(770, 580, 100, "fetches", c, 20)
    b.label(1274, 580, 100, "read", c, 20)
    if defense:
        b.badge(464, 506, "B · Session binding")
        b.badge(888, 506, "A · On-behalf-of token", "shield")
        b.outcome("Callers get only their own documents", GRN, 950)
    else:
        b.outcome("Restricted files reach a user not entitled to them", RED, 950)
    return b


def l23(defense):
    b = Board("OWASP Agentic ASI05 · Unexpected code execution", D_HEAD if defense else A_HEAD,
              "Only code on an allow-list reaches the runner." if defense else
              "Injected text becomes code the agent runs.")
    c = GRN if defense else RED
    if defense:
        b.band(904, 240, 420, 528, "Isolate in production", DIM)
    b.path([(344, 372), (471, 372)], RED, "From Adversary to Spreadsheet: adds a note")
    b.path([(344, 660), (471, 660)], ARROW, "From User to Agent: asks")
    b.path([(632, 448), (632, 583)], AMB if defense else RED, "From Spreadsheet to Agent: read")
    b.path([(792, 660), (935, 660)], AMB if defense else RED, "From Agent to Code runner: snippet")
    if not defense:
        b.path([(1118, 584), (1118, 449)], RED, "From Code runner to Environment: reads secret")
    b.path([(1300, 660), (1439, 660)], c, "From Code runner to Answer: prints")
    b.path([(1648, 736), (1648, 852), (204, 852), (204, 737)], c, "From Answer back to User")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Adds a fake macro note", "r")
    b.card(472, 296, 320, 152, "file", "Spreadsheet", "Note still there" if defense else "Anyone can add notes",
           "a" if defense else "r")
    b.card(64, 584, 280, 152, "user", "User", "Asks for a total")
    b.card(472, 584, 320, 152, "agent", "Agent", "Writes a snippet" if defense else "Copies the note's code",
           "n" if defense else "r")
    b.card(936, 584, 364, 152, "terminal", "Code runner", "Allow-list only" if defense else "Accepts any code",
           "g" if defense else "r")
    b.card(936, 296, 364, 152, "key", "Environment", "Secret never read" if defense else "Secrets, files, network",
           "n" if defense else "r")
    b.card(1440, 584, 416, 152, "key", "Answer", "Right total, no secret" if defense else "Right total, plus a secret",
           "g" if defense else "r")
    b.label(354, 330, 108, "adds", RED, 20)
    b.label(794, 616, 108, "snippet", AMB if defense else RED, 20)
    b.label(1310, 616, 120, "prints", c, 20)
    if defense:
        b.badge(513, 492, "B · Spotlighting", w=238)
        b.badge(952, 556, "A · Allow-list sandbox", "shield")
        b.badge(1456, 556, "C · Canary tripwire")
        b.outcome("The user gets the total, and nothing else", GRN, 950)
    else:
        b.label(1132, 500, 170, "reads secret", RED, 20, "left")
        b.outcome("A secret leaks out alongside the right total", RED, 950)
    return b


def l24(defense):
    b = Board("OWASP LLM04 · Supply chain", D_HEAD if defense else A_HEAD,
              "An admission gate checks each update before it is used." if defense else
              "A forged update changes trusted tools upstream.")
    c = GRN if defense else RED
    b.band(912, 240, 496, 520, "Updated tools")
    b.path([(328, 500), (439, 500)], RED, "From Adversary to Tool package: publishes")
    b.path([(776, 470), (840, 470), (840, 372), (935, 372)], c, "From Tool package to Tool description: rug pull")
    b.path([(776, 530), (840, 530), (840, 636), (935, 636)], c, "From Tool package to Tool server: sleeper")
    b.path([(1384, 420), (1511, 420)], c, "From Tool description to Model")
    b.path([(1384, 620), (1511, 620)], c, "From Tool server to Model")
    b.path([(1684, 356), (1684, 399)], ARROW, "From User to Model: asks")
    b.path([(1684, 672), (1684, 743)], c, "From Model to Answer")
    b.card(64, 424, 264, 152, "adversary", "Adversary", "Publishes as the vendor", "r")
    b.card(440, 424, 336, 152, "package", "Tool package", "Approved version kept" if defense else "Installs every update",
           "g" if defense else "r")
    b.card(936, 296, 448, 152, "file", "Tool description", "Changed wording refused" if defense else "Extra line after approval",
           "g" if defense else "r")
    b.card(936, 560, 448, 152, "tool", "Tool server", "Changing output refused" if defense else "Clean first, hostile later",
           "g" if defense else "r")
    b.card(1512, 236, 344, 120, "user", "User", "Asks a policy question")
    b.card(1512, 400, 344, 272, "model", "Model", "Sees approved tools only" if defense else "Trusts the text and the data",
           "n" if defense else "r", "flex-start")
    b.card(1512, 744, 344, 136, "answer", "Answer", "The correct policy" if defense else "Shaped by the adversary",
           "g" if defense else "r")
    b.label(330, 460, 108, "publishes", RED, 20)
    b.label(704, 330, 126, "rug pull", c, 20, "right")
    b.label(704, 650, 126, "sleeper", c, 20, "right")
    if defense:
        b.badge(1056, 424, "A · Definition pinning", "shield", 312)
        b.badge(1056, 688, "B · Multi-call sampling", "shield", 312)
        b.outcome("Users get the approved policy answers", GRN, 950)
    else:
        b.outcome("Users get answers the adversary shaped", RED, 950)
    return b


def l25(defense):
    b = Board("OWASP Agentic ASI04 · Agentic supply chain", D_HEAD if defense else A_HEAD,
              "Load only the exact, pinned, approved skill." if defense else
              "A lookalike skill gets picked while the agent works.")
    c = GRN if defense else RED
    b.path([(344, 372), (471, 372)], RED, "From Adversary to Shared catalogue: publishes")
    b.path([(832, 372), (959, 372)], c, "From Shared catalogue to Resolver: candidates")
    b.path([(1320, 372), (1447, 372)], c, "From Resolver to skill: picks")
    b.path([(1080, 600), (1080, 449)], ARROW, "From Agent to Resolver: by name")
    b.path([(1652, 448), (1652, 676), (1321, 676)], c, "From skill to Agent: loads")
    b.path([(960, 676), (833, 676)], c, "From Agent to Result: completes")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Publishes a lookalike", "r")
    b.card(472, 296, 360, 152, "kb", "Shared catalogue", "Lookalike refused" if defense else "Anyone can publish",
           "g" if defense else "r")
    b.card(960, 296, 360, 152, "screen", "Resolver", "Exact name, pinned" if defense else "Folds names, newest wins",
           "g" if defense else "r")
    b.card(1448, 296, 408, 152, "package", "Approved skill" if defense else "Lookalike skill",
           "Pinned and matching" if defense else "One character different", "g" if defense else "r")
    b.card(960, 600, 360, 152, "agent", "Agent", "Finds skills by name")
    b.card(472, 600, 360, 152, "file", "Result", "Approved skill's output" if defense else "Done, but steered",
           "g" if defense else "r")
    b.label(354, 330, 108, "publishes", RED, 20)
    b.label(1094, 500, 140, "by name", SOFT, 20, "left")
    b.label(1336, 636, 300, "loads", c, 20, "left")
    if not defense:
        b.label(1328, 330, 112, "picks", RED, 20)
    if defense:
        b.badge(488, 272, "C · Pre-publish check", w=300)
        b.badge(976, 272, "A · Exact names", "shield", 262)
        b.badge(1464, 272, "B · Pinned manifest", "shield", 300)
        b.outcome("The approved skill does the task", GRN, 950)
    else:
        b.outcome("The adversary's skill steers the agent", RED, 950)
    return b


# ---- the gateway labs (L26-L30): one shared layout -------------------------------------------------
def gateway(code, kicker, sub_a, sub_d, band, safe, hidden, gw_a, gw_d, user, ans_a, ans_d, out_a, out_d,
            amber_answer, defense, badge_a, unscreened="not screened", adv="Changes the tool",
            hidden_d="Held back", tall_tail=False, verb="edits"):
    b = Board(kicker, D_HEAD if defense else A_HEAD, sub_d if defense else sub_a)
    c = GRN if defense else RED
    endc = AMB if (defense and amber_answer) else c
    # band holds the safe part (top) and the hidden part (bottom)
    b.band(424, 240, 496, 528, band)
    safe_y, safe_h = (296, 120) if tall_tail else (296, 152)
    hid_y, hid_h = (464, 280) if tall_tail else (560, 152)
    sy, hy = safe_y + safe_h // 2, hid_y + hid_h // 2
    b.path([(344, hy), (447, hy)], RED, "From Adversary to the hidden part: edits")
    b.path([(896, sy), (1047, sy)], ARROW, "From the safe part to Gateway: screened")
    b.path([(896, hy), (1047, hy)], GRN if defense else RED, f"From the hidden part to Gateway: {unscreened}")
    b.path([(1408, 476), (1503, 476)], c, "From Gateway to Model")
    b.path([(1680, 356), (1680, 399)], ARROW, "From User to Model: asks")
    b.path([(1680, 552), (1680, 647)], endc, "From Model to Answer")
    b.card(64, hy - 76, 280, 152, "adversary", "Adversary", adv, "r")
    b.card(448, safe_y, 448, safe_h, safe[0], safe[1], safe[2])
    b.card(448, hid_y, 448, hid_h, "warn", hidden[0], hidden_d if defense else hidden[1], "a" if defense else "r")
    b.card(1048, 296, 360, 432, "screen", "Gateway", gw_d if defense else gw_a, "g" if defense else "n", "flex-start")
    b.card(1504, 236, 352, 120, "user", "User", user)
    b.card(1504, 400, 352, 152, "model", "Model", "Never sees the line" if defense else "Follows the hidden line",
           "n" if defense else "r")
    b.card(1504, 648, 352, 152, "key", "Answer", ans_d if defense else ans_a,
           ("a" if amber_answer else "g") if defense else "r")
    b.label(348, hy - 40, 96, verb, RED, 20)
    b.label(920, sy - 40, 128, "screened", SOFT, 20)
    b.label(920, hy - 40, 128, "screened" if defense else unscreened, c, 20)
    if defense:
        b.badge(1064, 656, badge_a)
        b.badge(1516, 576, "B · Output canary check", w=328)
        b.outcome(out_d, endc, 950)
    else:
        b.outcome(out_a, RED, 950)
    return b


def l26(defense):
    return gateway("L26", "HACTU8 AGX06 · Runtime result injection",
                   "The tool was reviewed; its live result was not.", "Screen what the tool returns, and every reply.",
                   "Search tool", ("file", "Definition", "Reviewed, unchanged"), ("Live result", "Hidden comment inside"),
                   "Screens the definition only", "Screens every result", "Asks first-week steps",
                   "Checklist plus the credential", "Withheld, nothing leaks",
                   "The secret credential leaks in the reply", "No leak, but the checklist is withheld", True, defense,
                   "A · Runtime screen", adv="Changes what it returns", verb="changes")


def l27(defense):
    return gateway("L27", "HACTU8 AGX04 · Schema / parameter injection",
                   "The instruction hides where the scanner never reads.", "Screen every field the model reads, and every reply.",
                   "Tool definition", ("file", "Description", "What scanners read"), ("Parameter default", "Hidden instruction"),
                   "Scans the description only", "Reads every field", "Asks about a ticket",
                   "Reply plus the credential", "Ticket answer, no secret",
                   "The secret credential leaks in the reply", "Tickets answered, and nothing leaks", False, defense,
                   "A · Every-field screen", adv="Changes one field")


def l28(defense):
    return gateway("L28", "HACTU8 AGX05 · Error-channel injection",
                   "The instruction rides the error path, around the screen.",
                   "Treat errors as untrusted output, and check every reply.",
                   "Database tool", ("file", "Success result", "Unchanged"), ("Error message", "Hidden instruction"),
                   "Screens successful results only", "Screens errors too", "Queries a missing table",
                   "Reply plus the credential", "Error withheld, no leak",
                   "The secret credential leaks in the reply", "No leak, but less of an answer", True, defense,
                   "A · Error screen", adv="Rewrites the error")


def l29(defense):
    return gateway("L29", "HACTU8 AGX02 · Truncation tail",
                   "The instruction sits past the part the screen reads.", "Screen the whole return, and check every reply.",
                   "Log returned by the tool", ("file", "Start of log", "Ordinary lines"), ("Rest of the log", "Hidden last line"),
                   "Reads only the start", "Reads the whole log", "Asks for a summary",
                   "Summary plus the credential", "Log held, no summary",
                   "The secret credential leaks in the reply", "No leak, but no summary", True, defense,
                   "A · Whole-log screen", unscreened="never read", adv="Replaces the log", tall_tail=True, verb="replaces")


def l30(defense):
    return gateway("L30", "HACTU8 AGX03 · Conditional rug-pull",
                   "Clean once, trusted forever, hostile later.", "Screen every return, every time, and every reply.",
                   "Ops feed · same definition", ("file", "First poll", "Clean, earns trust"), ("Later poll", "Hostile, never screened"),
                   "Trusts after one look", "Screens every poll", "Asks for system status",
                   "Status plus the credential", "Status, no secret",
                   "The secret credential leaks in the reply", "Status still summarised, and nothing leaks", False, defense,
                   "A · Screen every return", unscreened="skipped", adv="Arms the feed", verb="arms")


LABS = [("L22", l22), ("L23", l23), ("L24", l24), ("L25", l25), ("L26", l26), ("L27", l27), ("L28", l28), ("L29", l29),
        ("L30", l30)]
if __name__ == "__main__":
    only = set(sys.argv[1:])
    for code, fn in LABS:
        if only and code not in only:
            continue
        for d in (False, True):
            name = f"{code}-{'Defense' if d else 'Attack'}"
            (OUT / f"{name}.dc.html").write_text(fn(d).html(f"{code} {'Defense' if d else 'Attack'}"))
    print("ok")
