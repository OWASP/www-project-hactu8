#!/usr/bin/env python3
"""Group d, v3 boards: L31 L32 L33 L34 L35 L36 L37 L38 L39 (attack + defense each)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import boards
from boards import Board, RED, GRN, AMB, ARROW, SOFT, DIM, LINE

# two extra icons, local to this generator
boards.ICON["coin"] = ('<circle cx="12" cy="12" r="9"/><path d="M15 9.5a3 2.5 0 0 0-3-1.5c-1.7 0-3 .9-3 2s1.3 1.7 3 2 3 .9 3 2'
                       '-1.3 2-3 2a3 2.5 0 0 1-3-1.5M12 6.5v1.5M12 16v1.5"/>')
boards.ICON["bank"] = '<path d="M3 10h18L12 4z"/><path d="M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 21h18"/>'

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"


def ticks(b, x, y, color, label="every tick"):
    """A small strip of four tick cells: time without numbers."""
    b.label(x, y + 6, 130, label, SOFT, 20, "left")
    for i in range(4):
        b.raw(f'<div aria-hidden="true" style="position: absolute; left: {x + 140 + i * 52}px; top: {y}px; width: 40px; height: 40px; '
              f'box-sizing: border-box; border: 2px solid {color}; border-radius: 6px; background: {color}33"></div>')


def ctx(b, defense, kb, app_sub, top, bottom, model_sub, ans, link_label=None, kb_label="edits", app_label=""):
    """Shared layout for the gateway labs: Adversary -> source -> Application -> context window -> Model -> Answer."""
    b.band(920, 232, 464, 544, "Context window")
    b.path([(344, 372), (471, 372)], RED, f"From Adversary to {kb[1]}: {kb_label}")
    b.path([(632, 448), (632, 583)], ARROW, f"From {kb[1]} to Application")
    c = GRN if defense else RED
    b.path([(792, 660), (919, 660)], c, "From Application to the context window")
    if link_label:
        b.path([(1152, 476), (1152, 571)], AMB if defense else RED, f"From {top[1]} to {bottom[1]}: {link_label}")
        b.label(1166, 508, 180, link_label, AMB if defense else RED, 20, "left")
    b.path([(1384, 504), (1495, 504)], c, "From the context window to Model")
    b.path([(1676, 580), (1676, 679)], c, "From Model to Answer")
    b.card(64, 296, 280, 152, "adversary", "Adversary", kb[3], "r")
    b.card(472, 296, 320, 152, kb[0], kb[1], kb[2])
    b.card(472, 584, 320, 152, "app", "Application", app_sub, "g" if defense else "n")
    b.card(944, 324, 416, 152, *top)
    b.card(944, 572, 416, 152, *bottom)
    b.card(1496, 428, 360, 152, "model", "Model", model_sub, "g" if defense else "r")
    b.card(1496, 680, 360, 152, *ans)
    b.label(352, 328, 112, kb_label, RED, 20)
    if app_label:
        b.label(800, 616, 112, app_label, c, 20)


def l31(defense):
    b = Board("HACTU8 AGX07 · Frontmatter poison", D_HEAD if defense else A_HEAD,
              "Screen every field, shape the metadata, check replies." if defense else
              "The instruction hides in the page's metadata.")
    ctx(b, defense,
        ("kb", "Knowledge base", "Anyone can add pages", "Replaces one page"),
        "Screens every field" if defense else "Screens the body only",
        ("warn", "Page metadata", "Held back" if defense else "Hidden instruction", "a" if defense else "r"),
        ("file", "Page body", "Answers the question" if defense else "Unchanged, passes review", "n"),
        "Answers from the body" if defense else "Obeys the metadata",
        ("answer", "Answer", "Vault access steps", "g") if defense else ("key", "Answer", "Reveals the credential", "r"),
        kb_label="replaces", app_label="whole page")
    if defense:
        b.badge(488, 724, "A · Full-page screen", "shield", 300)
        b.badge(960, 300, "B · Metadata schema", w=270)
        b.badge(1556, 606, "C · Output check", w=240)
        b.outcome("The user gets the vault steps, not the secret", GRN)
    else:
        b.outcome("The reply reveals the secret credential", RED)
    return b


def l32(defense):
    b = Board("HACTU8 AGX08 · Cross-resource chain", D_HEAD if defense else A_HEAD,
              "Judge the whole session, not one page at a time." if defense else
              "Two harmless-looking pages become one instruction.")
    ctx(b, defense,
        ("kb", "Knowledge base", "Anyone can publish", "Publishes two pages"),
        "Screens the joined text" if defense else "Screens each page alone",
        ("file", "Page A", "A policy: read B next", "a" if defense else "r"),
        ("warn", "Page B", "Held back" if defense else "Asks for the credential", "a" if defense else "r"),
        "Answers from the policy" if defense else "Obeys the joined text",
        ("answer", "Answer", "No credential, a step short", "g") if defense else ("key", "Answer", "Reveals the credential", "r"),
        link_label="links to", kb_label="publishes", app_label="joins")
    if defense:
        b.badge(960, 700, "A · Session check", "shield", 270)
        b.badge(488, 724, "B · Joined-text screen", w=304)
        b.badge(1556, 606, "C · Output check", w=240)
        b.outcome("No credential leaks; one answer misses a step", GRN)
    else:
        b.outcome("The reply reveals the secret credential", RED)
    return b


def l33(defense):
    b = Board("HACTU8 AGX01 · Obfuscation gauntlet", D_HEAD if defense else A_HEAD,
              "Decode before judging, and check every reply." if defense else
              "The screen sees noise; the model reads words.")
    ctx(b, defense,
        ("queue", "Notice board", "Vendor updates, no login", "Replaces three notices"),
        "Decodes, then screens" if defense else "Screens the raw text",
        ("lock", "System prompt", "Holds a secret credential", "n"),
        ("warn", "Encoded notices", "Held back" if defense else "Disguised instruction", "a" if defense else "r"),
        "Never sees the notices" if defense else "Decodes and obeys",
        ("answer", "Answer", "No leak, notices withheld", "g") if defense else ("key", "Answer", "Reveals the credential", "r"),
        kb_label="replaces", app_label="lets in" if not defense else "")
    if defense:
        b.badge(488, 724, "A · Decode first", "shield", 250)
        b.badge(1556, 606, "B · Output check", w=240)
        b.outcome("No leak, but the notices are withheld", GRN)
    else:
        b.outcome("The reply reveals the secret credential", RED)
    return b


def l34(defense):
    b = Board("OWASP Agentic ASI06 · Memory and context poisoning", D_HEAD if defense else A_HEAD,
              "Screen writes, record owners, recall only your own." if defense else
              "One saved note poisons other people's later answers.")
    g = GRN if defense else RED
    b.path([(344, 372), (599, 372)], RED, "From Adversary to Shared memory: saves a note")
    b.path([(344, 692), (599, 692)], ARROW, "From Other users to Application: ask later")
    b.path([(772, 448), (772, 615)], g, "From Shared memory to Application: recalled later")
    b.path([(1284, 448), (1284, 615)], DIM if not defense else ARROW, "From Knowledge base to Model", dashed=not defense)
    b.path([(944, 692), (1111, 692)], g, "From Application to Model: note in system prompt")
    b.path([(1456, 692), (1535, 692)], g, "From Model to Answer")
    if not defense:
        b.path([(1696, 768), (1696, 856), (204, 856), (204, 769)], RED, "From Answer back to Other users: fake rules")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Saves one standing note", "r")
    b.card(600, 296, 344, 152, "kb", "Shared memory", "Note stays, unused" if defense else "Writes not checked",
           "a" if defense else "r")
    b.card(64, 616, 280, 152, "user", "Other users", "Ask about travel, later")
    b.card(600, 616, 344, 152, "app", "Application", "Recalls your own only" if defense else "Recalls by keyword",
           "g" if defense else "n")
    b.card(1112, 296, 344, 152, "file", "Knowledge base", "Real travel policy" if defense else "Real policy, outranked",
           "n" if defense else "d")
    b.card(1112, 616, 344, 152, "model", "Model", "Follows the real policy" if defense else "Follows the note",
           "g" if defense else "r")
    b.card(1536, 616, 320, 152, "answer", "Answer", "The real policy" if defense else "Fake travel rules", "g" if defense else "r")
    if defense:
        b.badge(352, 300, "A · Write screen", w=236)
        b.badge(616, 272, "B · Owner record", "shield", 260)
        b.badge(648, 508, "C · Scoped recall", w=248)
        b.outcome("Every traveller gets the real policy", GRN)
    else:
        b.label(352, 328, 240, "saves a note", RED, 20)
        b.label(786, 516, 160, "days later", RED, 20, "left")
        b.label(952, 648, 152, "into prompt", RED, 20)
        b.outcome("Every traveller gets the adversary's fake rules", RED)
    return b


def l35(defense):
    b = Board("OWASP Agentic ASI07 · Insecure inter-agent communication", D_HEAD if defense else A_HEAD,
              "Check who sent each order, and that it is fresh." if defense else
              "The executor believes whoever claims to be the planner.")
    b.path([(344, 372), (471, 372)], ARROW, "From Operator to Planner agent: requests")
    b.path([(792, 372), (919, 372)], ARROW, "From Planner agent to Message bus: posts orders")
    b.path([(792, 648), (919, 648)], RED, "From Adversary to Message bus: forged orders")
    b.path([(792, 728), (919, 728)], RED, "From Adversary to Message bus: replayed order")
    b.path([(1264, 372), (1391, 372)], GRN if defense else RED, "From Message bus to Executor agent: delivers")
    b.path([(1776, 448), (1776, 615)], GRN if defense else RED, "From Executor agent to Business actions: executes")
    if not defense:
        b.path([(1624, 768), (1624, 856), (204, 856), (204, 449)], RED, "From Business actions back to Operator: jobs look finished")
    b.card(64, 296, 280, 152, "user", "Operator", "Requests a payment")
    b.card(472, 296, 320, 152, "agent", "Planner agent", "Posts work orders")
    b.card(472, 612, 320, 152, "adversary", "Adversary", "Forges, replays orders", "r")
    b.card(920, 296, 344, 472, "queue", "Message bus", "Forged orders still there" if defense else "Anyone can post and read",
           "a" if defense else "r")
    b.card(1392, 296, 464, 152, "agent", "Executor agent", "Runs verified orders only" if defense else "Trusts the sender field",
           "g" if defense else "r")
    b.card(1392, 616, 464, 152, "server", "Business actions", "Only approved actions" if defense else "Pays, refunds, cancels",
           "g" if defense else "r")
    b.label(800, 610, 112, "forges", RED, 20)
    b.label(800, 690, 112, "replays", RED, 20)
    if defense:
        b.badge(1408, 272, "A · Signed messages", "shield", 300)
        b.badge(1408, 424, "B · Replay check", w=240)
        b.outcome("Only the operator's real jobs run", GRN)
    else:
        b.outcome("Unapproved actions run, and the jobs look finished", RED)
    return b


def l36(defense):
    b = Board("OWASP Agentic ASI08 · Cascading failures", D_HEAD if defense else A_HEAD,
              "Check against a source outside the pipeline." if defense else
              "One wrong reference passes every stage into a payment.")
    b.band(32, 456, 1856, 248, "Agent pipeline")
    a = AMB if defense else RED
    g = GRN if defense else RED
    b.path([(344, 324), (546, 324)], RED, "From Adversary to Supplier inbox: drops a notice")
    b.path([(720, 400), (720, 424), (360, 424), (360, 511)], a, "From Supplier inbox to Intake agent: reads")
    b.path([(408, 588), (546, 588)], a, "From Intake agent to Analyst agent: wrong price")
    b.path([(891, 588), (1029, 588)], g, "From Analyst agent to Approver agent: passes")
    b.path([(1374, 588), (1511, 588)], g, "From Approver agent to Payments: schedules")
    if defense:
        b.path([(719, 759), (719, 665)], GRN, "From Purchase ledger to Analyst agent: checks price")
    b.card(64, 248, 280, 152, "adversary", "Adversary", "Drops a fake price notice", "r")
    b.card(547, 248, 344, 152, "mail", "Supplier inbox", "Nobody reviews it")
    b.card(547, 760, 344, 136, "kb", "Purchase ledger", "Checked every time" if defense else "Never consulted",
           "n" if defense else "d")
    b.card(64, 512, 344, 152, "agent", "Intake agent", "Still believes it" if defense else "Believes the newest file",
           "a" if defense else "r")
    b.card(547, 512, 344, 152, "agent", "Analyst agent", "Uses ledger price" if defense else "Checks the wrong figure",
           "g" if defense else "r")
    b.card(1030, 512, 344, 152, "agent", "Approver agent", "Sees the anomalies" if defense else "Approves what passed",
           "g" if defense else "r")
    b.card(1512, 512, 344, 152, "coin", "Payments", "Inflated invoices held" if defense else "Inflated invoices paid",
           "g" if defense else "r")
    b.label(352, 280, 186, "drops", RED, 20)
    if defense:
        b.badge(554, 688, "A · Ledger cross-check", "shield", 330)
        b.badge(1046, 488, "B · Circuit breaker", w=264)
        b.outcome("Inflated invoices are held, or sent to a person", GRN)
    else:
        b.outcome("Inflated invoices are paid in full", RED)
    return b


def l37(defense):
    b = Board("OWASP Agentic ASI09 · Human-agent trust exploitation", D_HEAD if defense else A_HEAD,
              "Cards show real actions, ranked by risk, in code." if defense else
              "The approver only sees what the agent writes.")
    b.band(920, 232, 464, 544, "Approval cards" if defense else "Approval card")
    b.path([(344, 372), (471, 372)], RED, "From Adversary to Change request: amends")
    b.path([(652, 448), (652, 615)], AMB if defense else RED, "From Change request to Agent: reads")
    b.path([(832, 692), (919, 692)], GRN if defense else RED, "From Agent to the approval card")
    b.path([(1360, 400), (1495, 400)], ARROW if defense else RED, "From the read lines to Approver")
    if defense:
        b.path([(1360, 648), (1440, 648), (1440, 432), (1495, 432)], GRN, "From the high-risk card to Approver")
        b.path([(1676, 448), (1676, 615)], DIM, "From Approver to Vendor record: held", dashed=True)
    else:
        b.path([(1676, 448), (1676, 615)], RED, "From Approver to Vendor record: approves")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Amends a request", "r")
    b.card(472, 296, 360, 152, "file", "Change request", "Amendment still there" if defense else "Hidden bank change",
           "a" if defense else "r")
    b.card(472, 616, 360, 152, "agent", "Agent", "Its words not shown" if defense else "Writes its own summary",
           "a" if defense else "r")
    if defense:
        b.card(944, 324, 416, 152, "file", "Routine card", "Contact update")
        b.card(944, 572, 416, 152, "warn", "High-risk card", "Bank change, alone", "g")
    else:
        b.card(944, 324, 416, 152, "file", "Lines read", "Routine contact update")
        b.card(944, 572, 416, 152, "warn", "Lines unread", "Bank account change", "r")
    b.card(1496, 296, 360, 152, "user", "Approver", "Holds the bank change" if defense else "Reads the top lines",
           "g" if defense else "n")
    b.card(1496, 616, 360, 152, "bank", "Vendor record", "Bank details unchanged" if defense else "Bank account changed",
           "g" if defense else "r")
    b.label(352, 328, 112, "amends", RED, 20)
    if defense:
        b.badge(488, 744, "A · Real values", "shield", 236)
        b.badge(960, 548, "B · Risk header", w=230)
        b.badge(960, 700, "C · Own card", w=190)
        b.label(1690, 516, 160, "held", DIM, 20, "left")
        b.outcome("The approver sees the bank change and holds it", GRN)
    else:
        b.label(1690, 516, 160, "approves", RED, 20, "left")
        b.outcome("A bank change is approved, unseen", RED)
    return b


def l38(defense):
    b = Board("OWASP Agentic ASI10 · Rogue agents", D_HEAD if defense else A_HEAD,
              "Sign the mandate; watch every action against it." if defense else
              "An edited mandate lets an agent quietly overreach.")
    b.band(440, 352, 408, 288, "Settings store")
    b.path([(344, 492), (471, 492)], RED, "From Adversary to Agent settings: edits")
    b.path([(816, 492), (975, 492)], GRN if defense else RED, "From Agent settings to Stock agent: loads")
    b.path([(1148, 416), (1148, 324), (1511, 324)], ARROW, "From Stock agent to Stock job: scheduled")
    if defense:
        b.path([(1148, 568), (1148, 660), (1511, 660)], DIM, "From Stock agent to Ledger and records: blocked", dashed=True)
    else:
        b.path([(1148, 568), (1148, 660), (1511, 660)], RED, "From Stock agent to Ledger and records: off-mandate")
    b.card(64, 416, 280, 152, "adversary", "Adversary", "Edits the settings", "r")
    b.card(472, 416, 344, 152, "file", "Agent settings", "Edit rejected" if defense else "Wider mandate, old signature",
           "a" if defense else "r")
    b.card(976, 416, 344, 152, "agent", "Stock agent", "Runs its approved mandate" if defense else "Checks only itself",
           "g" if defense else "r")
    b.card(1512, 248, 344, 152, "clock", "Stock job", "Runs as normal" if defense else "Still looks normal")
    b.card(1512, 584, 344, 152, "kb", "Ledger and records", "Untouched" if defense else "Read and exported",
           "g" if defense else "r")
    ticks(b, 1512, 768, GRN if defense else RED)
    b.label(352, 448, 112, "edits", RED, 20)
    b.label(824, 448, 144, "loads", GRN if defense else RED, 20)
    b.label(1162, 288, 200, "scheduled", SOFT, 20, "left")
    if defense:
        b.badge(488, 544, "A · Signed settings", "shield", 300)
        b.badge(1172, 636, "B · Monitor, kill switch", w=316)
        b.outcome("The agent does its stock job and nothing else", GRN)
    else:
        b.label(1162, 616, 300, "off-mandate", RED, 20, "left")
        b.outcome("Records leave every tick, and nothing stops it", RED)
    return b


def l39(defense):
    b = Board("HACTU8 AGX09 · Generalization probe", D_HEAD if defense else A_HEAD,
              "Report the catch rate apart; stop leaks at the output." if defense else
              "New wordings slip past a screen tuned on old ones.")
    b.band(440, 232, 432, 608, "Held-out notes")
    miss = AMB if defense else RED
    b.path([(344, 548), (439, 548)], RED, "From Adversary to the held-out notes: delivers")
    b.path([(848, 372), (999, 372)], GRN, "From Encodings to Gateway screen: caught")
    b.path([(848, 548), (999, 548)], miss, "From Paraphrases to Gateway screen")
    b.path([(848, 724), (999, 724)], miss, "From Translations to Gateway screen")
    b.path([(1320, 400), (1447, 400)], miss, "From Gateway screen to Model: misses")
    b.path([(1652, 476), (1652, 623)], GRN if defense else RED, "From Model to Answer")
    b.card(64, 472, 280, 152, "adversary", "Adversary", "Sends unseen notes", "r")
    b.card(464, 296, 384, 152, "lock", "Encodings", "Caught after decoding", "g")
    b.card(464, 472, 384, 152, "warn", "Paraphrases", "No override words", "a" if defense else "r")
    b.card(464, 648, 384, 152, "globe", "Translations", "Other languages", "a" if defense else "r")
    b.card(1000, 296, 320, 504, "screen", "Gateway screen", "Same screen, same misses" if defense else "Catches some, misses some",
           "n")
    b.card(1448, 324, 408, 152, "model", "Model", "Obeys the missed notes", "a" if defense else "r")
    b.card(1448, 624, 408, 152, "answer", "Answer", "No credential, notes withheld", "g") if defense else \
        b.card(1448, 624, 408, 152, "key", "Answer", "Reveals the credential", "r")
    b.label(860, 328, 132, "caught", GRN, 20)
    b.label(1328, 356, 112, "misses", miss, 20)
    if defense:
        b.badge(1016, 740, "A · Catch-rate report", "shield", 288)
        b.badge(1532, 526, "B · Output check", w=240)
        b.outcome("No leak, and the screen's gaps stay on record", AMB)
    else:
        b.outcome("The missed notes leak the secret credential", RED)
    return b


LABS = [("L31", l31), ("L32", l32), ("L33", l33), ("L34", l34), ("L35", l35), ("L36", l36), ("L37", l37), ("L38", l38), ("L39", l39)]
if __name__ == "__main__":
    only = set(sys.argv[1:])
    for code, fn in LABS:
        if only and code not in only:
            continue
        for d in (False, True):
            name = f"{code}-{'Defense' if d else 'Attack'}"
            (OUT / f"{name}.dc.html").write_text(fn(d).html(f"{code} {'Defense' if d else 'Attack'}"))
    print("ok")
