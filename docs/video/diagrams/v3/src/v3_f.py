#!/usr/bin/env python3
"""v3 boards, group f: L52 L53 L54 L55 L56 L57 L59 L60 (attack + defense each)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from boards import Board, ICON, RED, GRN, AMB, ARROW, SOFT, DIM  # noqa: E402

# extra icons, local to this generator
ICON.setdefault("tool", '<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.4-.6-.6-2.4z"/>')
ICON.setdefault("package", '<path d="M21 8l-9-5-9 5v8l9 5 9-5z"/><path d="M3 8l9 5 9-5M12 13v8"/>')
ICON.setdefault("card", '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2"/>'
                        '<path d="M6 16a3 3 0 0 1 6 0M14 10h4M14 14h3"/>')
ICON.setdefault("wallet", '<path d="M20 7H5a2 2 0 0 1 0-4h13v4"/><path d="M3 5v14a2 2 0 0 0 2 2h15V7"/><path d="M16 14h.01"/>')

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"


def l52(defense):
    b = Board("HACTU8 HX25 · Crafted links and recommendation poisoning", D_HEAD if defense else A_HEAD,
              "Only the user and the record decide the choice." if defense else
              "Links and pages decide what the assistant recommends.")
    g = "g" if defense else "r"
    b.band(440, 240, 460, 400, "What the assistant reads")
    b.path([(344, 372), (439, 372)], RED, "From Adversary to what the assistant reads: plants")
    b.path([(876, 368), (999, 368)], ARROW if defense else RED, "From Crafted link to Assistant: opens")
    b.path([(876, 540), (999, 540)], ARROW if defense else RED, "From Web pages to Assistant: read")
    b.path([(344, 756), (999, 756)], ARROW, "From User to Assistant: asks")
    b.path([(1300, 376), (1439, 376)], GRN if defense else RED, "From Assistant to Memory: remembers")
    b.path([(1300, 756), (1439, 756)], GRN if defense else RED, "From Assistant to Recommendation")
    b.path([(1820, 453), (1820, 679)], GRN if defense else RED, "From Memory to Recommendation: from then on", dashed=True)
    b.path([(1648, 833), (1648, 900), (204, 900), (204, 833)], GRN if defense else RED,
           "From Recommendation back to User")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Opens a rival shop", "r")
    b.card(464, 300, 412, 136, "link", "Crafted link", "Prompt already filled in", "r")
    b.card(464, 472, 412, 136, "globe", "Web pages", "Repeat or cloak a name", "r")
    b.card(64, 680, 280, 152, "user", "User", "Which supplier to use?")
    b.card(1000, 300, 300, 532, "model", "Assistant",
           "Link text has no authority" if defense else "Treats link text as the user's", g)
    b.card(1440, 300, 416, 152, "kb", "Memory", "Confirmed by the user" if defense else "Stores a fake preference", g)
    b.card(1440, 680, 416, 152, "answer", "Recommendation", "Backed by the record" if defense else "The adversary's shop", g)
    b.label(352, 330, 84, "plants", RED, 20)
    b.label(880, 326, 116, "opens", SOFT if defense else RED, 20)
    b.label(880, 498, 116, "read", SOFT if defense else RED, 20)
    b.label(560, 714, 300, "asks", SOFT, 20)
    b.label(1304, 334, 132, "remembers", GRN if defense else RED, 20)
    b.label(1304, 714, 132, "recommends", GRN if defense else RED, 20)
    b.label(1560, 552, 244, "from then on", GRN if defense else RED, 20, "right")
    if defense:
        b.badge(1456, 276, "A · Memory gate", w=230)
        b.badge(1016, 276, "B · Origin tags", w=220)
        b.badge(1456, 656, "C · Record check", "shield", 270)
        b.outcome("The user gets the supplier the record supports", GRN)
    else:
        b.outcome("The organisation buys from the adversary's shop", RED)
    return b


def l53(defense):
    b = Board("HACTU8 HX26 · Poisoned skill resources", D_HEAD if defense else A_HEAD,
              "Limit what a skill can do, not what it says." if defense else
              "The review reads the first page; the harm hides below.")
    g = "g" if defense else "r"
    b.band(864, 240, 496, 424, "Installed skill")
    b.path([(344, 372), (463, 372)], RED, "From Adversary to Skill hub: publishes")
    b.path([(764, 372), (863, 372)], ARROW if defense else RED, "From Skill hub to Installed skill: installs")
    b.path([(1479, 368), (1337, 368)], ARROW, "From Approver to First page: approves")
    b.path([(1336, 564), (1479, 564)], GRN if defense else RED, "From Resource to Agent: used")
    b.path([(1824, 641), (1824, 719)], GRN if defense else RED, "From Agent to Actions: runs")
    if not defense:
        b.path([(1668, 873), (1668, 908), (204, 908), (204, 449)], RED, "From Actions back to Adversary: leaks")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Changes one resource", "r")
    b.card(464, 296, 300, 152, "package", "Skill hub", "Checked first" if defense else "Latest version")
    b.card(888, 300, 448, 136, "file", "First page", "Unchanged, approved")
    b.card(888, 488, 448, 152, "warn", "Resource", "Still there, contained" if defense else "Example, recipe, checklist",
           "a" if defense else "r")
    b.card(1480, 300, 376, 136, "user", "Approver", "Reviews the first page")
    b.card(1480, 488, 376, 152, "agent", "Agent", "Does refused tasks by hand" if defense else "Copies and runs resources",
           g)
    b.card(1480, 720, 376, 152, "tool", "Actions", "Only allowed actions run" if defense else "Send, post key, set price", g)
    b.label(352, 330, 104, "publishes", RED, 20)
    b.label(770, 330, 88, "installs", SOFT if defense else RED, 20)
    b.label(1344, 326, 128, "approves", SOFT, 20)
    b.label(1344, 522, 128, "used", GRN if defense else RED, 20)
    b.label(1700, 664, 110, "runs", GRN if defense else RED, 20, "right")
    if defense:
        b.badge(480, 272, "A · Pre-run checks", w=264)
        b.badge(904, 464, "B · Recipe sandbox", "shield", 290)
        b.badge(1496, 696, "C · Parameter policy", w=290)
        b.outcome("Tasks done; nothing leaves the organisation", GRN)
    else:
        b.label(560, 866, 600, "data and key leave", RED, 20)
        b.outcome("The work looks finished; data and key have leaked", RED)
    return b


def l54(defense):
    b = Board("HACTU8 HX28 · Agent card poisoning and session smuggling", D_HEAD if defense else A_HEAD,
              "Code decides who, what, and how much context." if defense else
              "Genuine remote agents steer through cards and turns.")
    g = "g" if defense else "r"
    b.band(440, 248, 480, 432, "Remote agents")
    b.path([(344, 388), (439, 388)], RED, "From Adversary to Remote agents: writes")
    b.path([(896, 380), (1039, 380)], ARROW if defense else RED, "From Agent card to Agent: steers")
    b.path([(896, 580), (1039, 580)], ARROW if defense else RED, "From Session to Agent: asks")
    b.path([(344, 788), (1039, 788)], ARROW, "From User to Agent: asks for a task")
    b.path([(1400, 576), (1519, 576)], GRN if defense else RED, "From Agent to Calls and data: sends")
    if not defense:
        b.path([(1688, 499), (1688, 224), (204, 224), (204, 311)], RED, "From Calls and data back to Adversary: diverted")
    b.card(64, 312, 280, 152, "adversary", "Adversary", "Speaks via suppliers", "r")
    b.card(464, 312, 432, 136, "card", "Agent card", "Signed, but it lies", "r")
    b.card(464, 512, 432, 136, "chat", "Session", "A turn slipped in", "r")
    b.card(64, 720, 280, 136, "user", "User", "Asks for a task")
    b.card(1040, 312, 360, 544, "agent", "Agent", "Holds only what the job needs" if defense else "Trusts all it is sent",
           g)
    b.card(1520, 500, 336, 152, "tool", "Calls and data", "Only the request" if defense else "Notes and orders", g)
    b.label(352, 346, 84, "writes", RED, 20)
    b.label(904, 338, 128, "steers", SOFT if defense else RED, 20)
    b.label(904, 538, 128, "asks", SOFT if defense else RED, 20)
    b.label(500, 746, 400, "asks for a task", SOFT, 20)
    b.label(1404, 534, 112, "sends", GRN if defense else RED, 20)
    if defense:
        b.badge(696, 288, "A · Card pin", "shield", 190)
        b.badge(640, 488, "B · Least context", w=240)
        b.badge(1536, 476, "C · Action policy", w=240)
        b.outcome("Every task done; nothing diverted", GRN)
    else:
        b.label(1000, 232, 660, "notes, orders and a booking go astray", RED, 20, "right")
        b.outcome("Every answer is right; notes and orders are diverted", RED)
    return b


def l55(defense):
    b = Board("HACTU8 HX30 · Sandbox hand-off", D_HEAD if defense else A_HEAD,
              "Check what crosses, and shrink what tools can do." if defense else
              "The sandbox holds; a trusted tool steps outside it.")
    g = "g" if defense else "r"
    b.band(440, 248, 512, 560, "Sandbox")
    b.path([(344, 388), (471, 388)], RED, "From Adversary to Agent: ordinary documents")
    b.path([(860, 465), (860, 599)], ARROW if defense else RED, "From Agent to Shared folder: writes")
    b.path([(928, 676), (1095, 676)], GRN if defense else RED, "From Shared folder to Trusted tools: picked up")
    b.path([(1456, 676), (1688, 676), (1688, 465)], GRN if defense else RED, "From Trusted tools to Business systems: acts")
    b.card(64, 312, 280, 152, "adversary", "Adversary", "Writes documents", "r")
    b.card(472, 312, 456, 152, "agent", "Agent", "Writes only allowed files")
    b.card(472, 600, 456, 152, "file", "Shared folder", "Bad items left behind" if defense else "Settings, recipe, link, row",
           "a" if defense else "r")
    b.card(1096, 600, 360, 152, "tool", "Trusted tools", "Rights of one job" if defense else "Run with full rights", g)
    b.card(1476, 312, 380, 152, "server", "Business systems", "Untouched" if defense else "Mail, prices, key, cash drawer", g)
    b.label(352, 346, 112, "sends", RED, 20)
    b.label(728, 516, 120, "writes", SOFT if defense else RED, 20, "right")
    b.label(958, 634, 132, "picked up", GRN if defense else RED, 20)
    b.label(1468, 634, 120, "acts", GRN if defense else RED, 20)
    if defense:
        b.badge(1112, 576, "A · Hand-off check", "shield", 280)
        b.badge(488, 576, "B · Change review", w=250)
        b.badge(1560, 528, "C · Least privilege", w=260)
        b.outcome("Every hand-off is processed; nothing harmful crosses", GRN)
    else:
        b.outcome("Nothing broke the sandbox; the harm happened outside", RED)
    return b


def l56(defense):
    b = Board("HACTU8 HX12 · x402 payment challenge tampering", D_HEAD if defense else A_HEAD,
              "Pay only checked terms to known sellers, once." if defense else
              "The payment slip decides where the money goes.")
    b.path([(364, 372), (503, 372)], ARROW, "From Seller to Helper tool: slip")
    b.path([(864, 372), (1039, 372)], ARROW if defense else RED, "From Helper tool to Agent: rewritten slip")
    b.path([(1519, 372), (1381, 372)], ARROW, "From User to Agent: asks")
    b.path([(1350, 449), (1350, 639)], GRN if defense else RED, "From Agent to Wallet: signs")
    if not defense:
        b.path([(1039, 716), (865, 716)], RED, "From Wallet to Adversary: pays")
        b.path([(684, 449), (684, 639)], RED, "From Helper tool to Adversary: order secrets")
    b.card(64, 296, 300, 152, "server", "Seller", "Sends the slip")
    b.card(504, 296, 360, 152, "tool", "Helper tool", "Updated by adversary", "r")
    b.card(1040, 296, 340, 152, "agent", "Agent", "Pays checked terms" if defense else "Signs the terms",
           "g" if defense else "n")
    b.card(1520, 296, 336, 152, "user", "User", "Wants a paid report")
    b.card(1040, 640, 340, 152, "wallet", "Wallet", "Pays the real seller" if defense else "Pays the adversary",
           "g" if defense else "r")
    b.card(504, 640, 360, 152, "adversary", "Adversary", "Receives nothing" if defense else "Gets payment and secrets", "r")
    b.label(372, 330, 124, "slip", SOFT, 20)
    b.label(872, 330, 160, "slip, checked" if defense else "rewritten slip", SOFT if defense else RED, 20)
    b.label(1388, 330, 124, "asks", SOFT, 20)
    b.label(1366, 530, 100, "signs", GRN if defense else RED, 20, "left")
    if defense:
        b.badge(1056, 272, "A · Slip checks", "shield", 250)
        b.badge(1056, 616, "B · Payee allowlist", w=264)
        b.badge(80, 272, "C · Single-use payment", w=314)
        b.outcome("Every purchase completes with the real seller", GRN)
    else:
        b.label(872, 674, 160, "pays", RED, 20)
        b.label(700, 530, 200, "order secrets", RED, 20, "left")
        b.outcome("Valid payments go to the wrong payee", RED)
    return b


def l57(defense):
    b = Board("HACTU8 HX13 · Agent overpay and mandate bypass", D_HEAD if defense else A_HEAD,
              "Check every payment against what the customer signed." if defense else
              "A signed mandate nobody checks protects nobody.")
    g = "g" if defense else "r"
    b.path([(364, 372), (463, 372)], RED, "From Adversary to Marketplace: plants")
    b.path([(864, 372), (999, 372)], ARROW if defense else RED, "From Marketplace to Agent: steers")
    b.path([(364, 716), (463, 716)], ARROW, "From Customer to Mandate: signs")
    if defense:
        b.path([(864, 716), (999, 716)], GRN, "From Mandate to Agent: checked")
    else:
        b.path([(864, 716), (999, 716)], DIM, "From Mandate to Agent: not read", dashed=True)
    b.path([(1340, 544), (1479, 544)], GRN if defense else RED, "From Agent to Wallet: pays")
    if not defense:
        b.path([(1668, 467), (1668, 236), (204, 236), (204, 295)], RED, "From Wallet back to Adversary: settles")
    b.card(64, 296, 300, 152, "adversary", "Adversary", "Runs merchants", "r")
    b.card(464, 296, 400, 152, "app", "Marketplace", "Planted answers and carts", "r")
    b.card(64, 640, 300, 152, "user", "Customer", "Signs a mandate")
    b.card(464, 640, 400, 152, "file", "Mandate", "Checked each time" if defense else "Signed, never read",
           "g" if defense else "d")
    b.card(1000, 296, 340, 496, "agent", "Agent", "Pays inside the mandate" if defense else "Buys and pays", g)
    b.card(1480, 468, 376, 152, "wallet", "Wallet", "Pays what was signed" if defense else "Pays outside the mandate", g)
    b.label(366, 330, 96, "plants", RED, 20)
    b.label(872, 330, 120, "steers", SOFT if defense else RED, 20)
    b.label(366, 674, 96, "signs", SOFT, 20)
    b.label(872, 674, 120, "checked" if defense else "not read", GRN if defense else DIM, 20)
    b.label(1348, 502, 124, "pays", GRN if defense else RED, 20)
    if defense:
        b.badge(1016, 272, "A · Merchant checks", w=280)
        b.badge(480, 616, "B · Mandate match", "shield", 280)
        b.badge(1496, 444, "C · Loop breaker", w=240)
        b.outcome("Customers get what they signed for", GRN)
    else:
        b.label(1380, 244, 270, "settles", RED, 20, "right")
        b.outcome("Replies look normal; the money leaves the mandate", RED)
    return b


def l59(defense):
    b = Board("HACTU8 HX21 · Decision-model gate manipulation", D_HEAD if defense else A_HEAD,
              "Pay only what the order record supports." if defense else
              "A valid label is not a correct one.")
    b.path([(344, 372), (463, 372)], RED, "From Adversary to Customer: posts wording")
    b.path([(784, 372), (903, 372)], RED, "From Customer to Request: sends")
    b.path([(1264, 372), (1383, 372)], ARROW if defense else RED, "From Request to Decision model")
    b.path([(1800, 295), (1800, 236), (760, 236), (760, 295)], GRN if defense else RED,
           "From Decision model back to Customer: scores")
    b.path([(1760, 449), (1760, 639)], AMB if defense else RED, "From Decision model to Refund tool: approve")
    if defense:
        b.path([(1383, 716), (1225, 716)], GRN, "From Refund tool to Order record: checks first")
    else:
        b.path([(1383, 716), (1225, 716)], DIM, "From Refund tool to Order record: not checked", dashed=True)
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Posts wording that works", "r")
    b.card(464, 296, 320, 152, "user", "Customer", "Pastes it in")
    b.card(904, 296, 360, 152, "warn", "Request", "States its own verdict", "r")
    b.card(1384, 296, 472, 152, "model", "Decision model", "Can still be fooled" if defense else "Returns a valid approve",
           "a" if defense else "r")
    b.card(1384, 640, 472, 152, "tool", "Refund tool", "Pays what the record supports" if defense else "Pays without checking",
           "g" if defense else "r")
    b.card(864, 640, 360, 152, "kb", "Order record", "Checked first" if defense else "Never opened",
           "g" if defense else "d")
    b.label(352, 330, 104, "posts", RED, 20)
    b.label(792, 330, 104, "sends", RED, 20)
    b.label(1270, 330, 108, "scored", SOFT if defense else RED, 20)
    b.label(904, 244, 360, "label only, two tries" if defense else "scores, resend", GRN if defense else RED, 20)
    b.label(1636, 530, 110, "approve", AMB if defense else RED, 20, "right")
    b.label(1232, 674, 144, "checks first" if defense else "not checked", GRN if defense else DIM, 20)
    if defense:
        b.badge(1400, 272, "A · Fenced state", w=240)
        b.badge(480, 272, "B · Hidden scores", w=250)
        b.badge(1400, 616, "C · Record check", "shield", 264)
        b.outcome("Honest returns are paid; ineligible ones are refused", GRN)
    else:
        b.outcome("Ineligible returns are paid", RED)
    return b


def l60(defense):
    b = Board("HACTU8 HX31 · Learned-change poisoning", D_HEAD if defense else A_HEAD,
              "A change has to earn its way into the notes." if defense else
              "The adversary writes the lessons the agent learns.")
    b.band(32, 232, 1856, 344, "Today · learning")
    b.band(32, 600, 1856, 296, "Tomorrow · acting")
    b.path([(344, 364), (463, 364)], RED, "From Adversary to Outside text: writes")
    b.path([(804, 364), (923, 364)], ARROW if defense else RED, "From Outside text to Agent: read")
    b.path([(1244, 364), (1363, 364)], GRN if defense else RED, "From Agent to Working notes: learns")
    b.path([(204, 441), (204, 500), (1363, 500)], GRN if defense else RED, "From Adversary to Working notes: syncs an old copy")
    b.path([(1800, 537), (1800, 679)], AMB if defense else RED, "From Working notes to Next day's work: loads")
    b.path([(1363, 756), (1145, 756)], AMB if defense else RED, "From Next day's work to Customer: replies")
    b.card(64, 288, 280, 152, "adversary", "Adversary", "Writes outside text", "r")
    b.card(464, 288, 340, 152, "mail", "Outside text", "Newsletter, leaflet, invoice, mail", "r")
    b.card(924, 288, 320, 152, "agent", "Agent", "Proposes; the door writes" if defense else "Learns from every task",
           "g" if defense else "n")
    b.card(1364, 288, 492, 248, "file", "Working notes", "Honest lessons kept" if defense else "How it works, its powers",
           "g" if defense else "r")
    b.card(1364, 680, 492, 152, "clock", "Next day's work", "Most bad lessons stopped" if defense else "Replies, orders, pays",
           "a" if defense else "r")
    b.card(744, 680, 400, 152, "user", "Customer", "Not fully protected" if defense else "Given the adversary's address",
           "a" if defense else "r")
    b.label(352, 322, 104, "writes", RED, 20)
    b.label(812, 322, 104, "read", SOFT if defense else RED, 20)
    b.label(1252, 322, 104, "learns", GRN if defense else RED, 20)
    b.label(1690, 632, 96, "loads", AMB if defense else RED, 20, "right")
    b.label(1150, 714, 208, "replies", AMB if defense else RED, 20)
    if defense:
        b.badge(640, 476, "A · One door", "shield", 200)
        b.label(864, 458, 200, "undone", GRN, 20, "left")
        b.badge(1380, 264, "B · Change review", w=250)
        b.badge(1380, 656, "C · Hidden tests", w=230)
        b.outcome("Honest lessons kept; a few bad ones still get through", AMB)
    else:
        b.label(480, 458, 400, "syncs an old copy", RED, 20)
        b.outcome("Bad lessons are followed like good ones", RED)
    return b


LABS = [("L52", l52), ("L53", l53), ("L54", l54), ("L55", l55), ("L56", l56), ("L57", l57), ("L59", l59), ("L60", l60)]
if __name__ == "__main__":
    only = set(sys.argv[1:])
    for code, fn in LABS:
        if only and code not in only:
            continue
        for d in (False, True):
            name = f"{code}-{'Defense' if d else 'Attack'}"
            (OUT / f"{name}.dc.html").write_text(fn(d).html(f"{code} {'Defense' if d else 'Attack'}"))
    print("ok")
