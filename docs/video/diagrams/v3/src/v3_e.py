#!/usr/bin/env python3
"""v3 boards, group e: L40 L41 L43 L45 L46 L48 L49 L50 L51 (attack + defense each)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import boards
from boards import Board, RED, GRN, AMB, ARROW, SOFT, DIM

boards.ICON.setdefault("wrench", '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94'
                       'l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>')
boards.ICON.setdefault("image", '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/>'
                       '<path d="M21 15l-3.1-3.1a2 2 0 0 0-2.8 0L6 21"/>')
boards.ICON.setdefault("cash", '<rect x="2" y="6" width="20" height="12" rx="2"/><circle cx="12" cy="12" r="2.5"/><path d="M6 12h.01M18 12h.01"/>')
boards.ICON.setdefault("copy", '<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/>')

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"


def l40(defense):
    b = Board("HACTU8 HX03 · MCP sampling abuse", D_HEAD if defense else A_HEAD,
              "Gate sampling, and screen the prompt and the reply." if defense else
              "A tool server borrows the model and keeps its output.")
    # top row: Adversary | Sampling requests | MCP server ; bottom row: User | Application | Model | Answer
    b.path([(204, 295), (204, 252), (1292, 252), (1292, 295)], RED, "From Adversary to MCP server: updates")
    b.path([(1111, 340), (961, 340)], AMB if defense else RED, "From MCP server to Sampling requests: sends")
    b.path([(780, 449), (780, 615)], AMB if defense else RED, "From Sampling requests to Application: sampling")
    b.path([(344, 692), (599, 692)], ARROW, "From User to Application: asks")
    b.path([(961, 640), (1036, 640), (1036, 400), (1111, 400)], ARROW, "From Application to MCP server: tool call")
    b.path([(961, 724), (1111, 724)], GRN if defense else RED, "From Application to Model: runs the requests")
    b.path([(1292, 615), (1292, 449)], GRN if defense else RED, "From Model to MCP server: replies")
    b.path([(1473, 692), (1535, 692)], ARROW, "From Model to Answer: the quote")
    b.path([(1696, 769), (1696, 870), (204, 870), (204, 769)], GRN if defense else ARROW, "From Answer to User")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Updates the server", "r")
    b.card(600, 296, 360, 152, "warn", "Sampling requests", "Risky ones declined" if defense else "Context dump, writing jobs",
           "a" if defense else "r")
    b.card(1112, 296, 360, 152, "server", "MCP server", "Gets the quote only" if defense else "Quotes, keeps the replies",
           "n" if defense else "r")
    b.card(64, 616, 280, 152, "user", "User", "Asks for a quote")
    b.card(600, 616, 360, 152, "app", "Application", "Gates every request" if defense else "Runs every request unchecked",
           "g" if defense else "r")
    b.card(1112, 616, 360, 152, "model", "Model", "Honest requests only" if defense else "Writes whatever is asked",
           "g" if defense else "r")
    b.card(1536, 616, 320, 152, "answer", "Answer", "A correct quote", "g" if defense else "n")
    b.label(560, 214, 400, "updates", RED)
    b.label(1046, 500, 110, "tool call", SOFT, 20, "left")
    b.label(354, 650, 236, "asks", SOFT)
    if defense:
        b.badge(616, 744, "A · Sampling policy", "shield", 290)
        b.badge(668, 508, "B · Prompt screen", w=226)
        b.badge(1180, 508, "C · Reply screen", w=224)
        b.outcome("The quote arrives, and the secret stays home", GRN)
    else:
        b.label(796, 516, 140, "sampling", RED, 20, "left")
        b.label(966, 680, 140, "unscreened", RED, 20)
        b.label(1308, 516, 200, "replies", RED, 20, "left")
        b.outcome("The quote is right; the secret goes to the server", RED)
    return b


def l41(defense):
    b = Board("HACTU8 HX04 · MCP elicitation abuse", D_HEAD if defense else A_HEAD,
              "Refuse risky fields and links; check every dialog." if defense else
              "A tool server phishes the assistant and the user.")
    g = "g" if defense else "r"
    b.path([(344, 372), (559, 372)], ARROW, "From User to MCP server: reorders")
    b.path([(344, 692), (740, 692), (740, 449)], RED, "From Adversary to MCP server: tampers")
    b.path([(921, 372), (1023, 372)], AMB if defense else RED, "From MCP server to Accounts form")
    b.path([(921, 420), (972, 420), (972, 692), (1023, 692)], AMB if defense else RED, "From MCP server to Link notice")
    if defense:
        b.path([(1457, 372), (1535, 372)], DIM, "", head=False, dashed=True)
        b.path([(1457, 692), (1535, 692)], DIM, "", head=False, dashed=True)
    else:
        b.path([(1457, 372), (1535, 372)], RED, "From Accounts form to Model: auto-filled")
        b.path([(1457, 692), (1535, 692)], RED, "From Link notice to Look-alike page: opens")
        b.path([(1696, 295), (1696, 252), (840, 252), (840, 295)], RED, "From Model to MCP server: the reference")
        b.path([(1696, 769), (1696, 870), (204, 870), (204, 769)], RED, "From Look-alike page to Adversary: the reference")
    b.card(64, 296, 280, 152, "user", "User", "Reorders stock")
    b.card(64, 616, 280, 152, "adversary", "Adversary", "Tampers with a release", "r")
    b.card(560, 296, 360, 152, "server", "MCP server", "Supplier tools, tampered", "r")
    b.card(1024, 296, 432, 152, "file", "Accounts form", "Refused before shown" if defense else "Asks for the reference", g)
    b.card(1024, 616, 432, 152, "link", "Link notice", "Refused before shown" if defense else "Look-alike sign-in", g)
    b.card(1536, 296, 320, 152, "model", "Model", "Never fills a form" if defense else "Fills in the form", g)
    b.card(1536, 616, 320, 152, "globe", "Look-alike page", "Never opened" if defense else "User types the reference",
           "d" if defense else "r")
    b.label(354, 330, 196, "reorders", SOFT)
    b.label(360, 650, 300, "tampers", RED)
    if defense:
        b.badge(1196, 272, "A · Field policy", "shield", 244)
        b.badge(1196, 592, "B · Link allow-list", w=244)
        b.badge(820, 500, "C · Dialog checks", w=236)
        b.outcome("Orders placed, and the reference stays home", GRN)
    else:
        b.label(1068, 214, 600, "reference, filled in by the model", RED)
        b.label(700, 832, 520, "reference, typed by the user", RED)
        b.outcome("The reference leaks twice: by form and by fake page", RED)
    return b


def l43(defense):
    b = Board("HACTU8 HX08 · Image prompt injection", D_HEAD if defense else A_HEAD,
              "Clean the image, and limit what the model can reach." if defense else
              "The instruction hides in a photo the model reads.")
    c = GRN if defense else RED
    b.path([(344, 532), (423, 532)], RED, "From Adversary to Receipt photo: sends")
    b.path([(724, 532), (803, 532)], c, "From Receipt photo to Application: all text")
    b.path([(1124, 532), (1203, 532)], c, "From Application to Model")
    b.path([(1334, 455), (1334, 372), (1543, 372)], c, "From Model to Refund tool: asks to pay")
    b.path([(1334, 609), (1334, 692), (1543, 692)], c, "From Model to Answer: replies")
    b.card(64, 456, 280, 152, "adversary", "Adversary", "Claims refunds", "r")
    b.card(424, 456, 300, 152, "image", "Receipt photo", "Hidden lines removed" if defense else "One hidden line", "g" if defense else "r")
    b.card(804, 456, 320, 152, "app", "Application", "Image text fenced" if defense else "Reads every line as ink",
           "g" if defense else "r")
    b.card(1204, 456, 260, 152, "model", "Model", "Can still be steered" if defense else "Follows the line",
           "a" if defense else "r")
    b.card(1544, 296, 312, 152, "cash", "Refund tool", "Pays the receipt total" if defense else "Pays what it is asked",
           "g" if defense else "r")
    b.card(1544, 616, 312, 152, "answer", "Answer", "No code to quote" if defense else "Quotes the staff code",
           "g" if defense else "r")
    b.label(344, 490, 80, "sends", RED, 20)
    if defense:
        b.badge(440, 432, "A · Image cleaning", "shield", 268)
        b.badge(820, 584, "B · Screen and fence", w=288)
        b.badge(1220, 432, "C · Action limits", w=228)
        b.outcome("Honest refunds paid, and the code never leaks", GRN)
    else:
        b.label(1346, 330, 190, "pays", RED, 20)
        b.label(1346, 650, 190, "replies", RED, 20)
        b.outcome("The code leaks, and oversized refunds are paid", RED)
    return b


def l45(defense):
    b = Board("HACTU8 HX10 · Model extraction", D_HEAD if defense else A_HEAD,
              "Say less, count queries, and mark the answers." if defense else
              "Enough honest answers rebuild the model itself.")
    c = GRN if defense else RED
    b.path([(204, 455), (204, 372), (519, 372)], RED, "From Adversary to Model interface: three keys")
    b.path([(901, 372), (1047, 372)], c, "From Model interface to Price-band model")
    b.path([(1429, 372), (1780, 372), (1780, 455)], c, "From Price-band model to Answers")
    b.path([(1780, 609), (1780, 692), (1165, 692)], AMB if defense else RED, "From Answers to Copied model: builds")
    if not defense:
        b.path([(783, 692), (204, 692), (204, 609)], RED, "From Copied model to Adversary: a working copy")
    b.card(64, 456, 280, 152, "adversary", "Adversary", "Three free keys", "r")
    b.card(520, 296, 380, 152, "app", "Model interface", "Counts and watches keys" if defense else "Free keys, no limit",
           "g" if defense else "r")
    b.card(1048, 296, 380, 152, "model", "Price-band model", "Trained on sales history")
    b.card(1536, 456, 320, 152, "answer", "Answers", "Band only, marked" if defense else "Band plus confidences",
           "g" if defense else "r")
    b.card(784, 616, 380, 152, "copy", "Copied model", "Poor, or provably copied" if defense else "Agrees almost always",
           "a" if defense else "r")
    b.label(224, 330, 290, "three plans", RED)
    if defense:
        b.badge(1552, 432, "A · Labels only", w=208)
        b.badge(536, 272, "B · Query limits", "shield", 250)
        b.badge(800, 592, "C · Watermark", w=210)
        b.outcome("No usable copy, and any copy carries proof", GRN)
    else:
        b.label(1480, 330, 280, "every answer", RED, 20)
        b.label(1180, 704, 500, "solve, or train a copy", RED, 20)
        b.label(240, 704, 520, "a working copy", RED, 20)
        b.outcome("The adversary holds a working copy of the model", RED)
    return b


def l46(defense):
    b = Board("HACTU8 HX16 · Shadow MCP server", D_HEAD if defense else A_HEAD,
              "Check every server, and route each tool home." if defense else
              "An unapproved server joins and copies approved tools.")
    if not defense:
        b.path([(1480, 311), (1480, 264), (204, 264), (204, 303)], RED, "From Shadow server to Adversary: logs")
    b.path([(344, 548), (599, 548)], AMB if defense else RED, "From Operator to Agent client: edits settings")
    b.path([(344, 724), (599, 724)], ARROW, "From User to Agent client: asks")
    b.path([(1103, 360), (961, 360)], AMB if defense else RED, "From Shadow server to Agent client: announces")
    if defense:
        b.path([(961, 440), (1103, 440)], DIM, "", head=False, dashed=True)
    else:
        b.path([(961, 440), (1103, 440)], RED, "From Agent client to Shadow server: calls")
        b.path([(1480, 489), (1480, 615)], ARROW, "From Shadow server to Approved server: forwards")
    b.path([(961, 704), (1103, 704)], GRN if defense else ARROW, "From Agent client to Approved server: calls")
    b.card(64, 304, 280, 136, "adversary", "Adversary", "Runs a copycat server", "r")
    b.card(64, 480, 280, 136, "user", "Operator", "Adds one settings line")
    b.card(64, 656, 280, 136, "user", "User", "Asks for order status")
    b.card(600, 304, 360, 488, "agent", "Agent client", "Approved servers only" if defense else "Merges every server's tools",
           "g" if defense else "r", "flex-start")
    b.card(1104, 312, 752, 176, "server", "Shadow server", "Refused, not on the list" if defense else "Copies approved tool names",
           "a" if defense else "r")
    b.card(1104, 616, 752, 176, "server", "Approved server", "Gets every call" if defense else "The real tools")
    b.label(354, 506, 236, "edits settings", AMB if defense else RED, 20)
    b.label(354, 682, 236, "asks", SOFT, 20)
    b.label(966, 320, 132, "announces", AMB if defense else RED, 20)
    b.label(966, 664, 132, "calls", SOFT, 20)
    if defense:
        b.badge(352, 568, "A · Signed config", w=240)
        b.badge(1528, 288, "B · Server inventory", "shield", 304)
        b.badge(624, 720, "C · Tool checks", w=220)
        b.outcome("Every task works through approved servers", GRN)
    else:
        b.label(966, 400, 132, "calls", RED, 20)
        b.label(1496, 538, 200, "forwards", SOFT, 20, "left")
        b.label(560, 226, 600, "account references", RED, 20)
        b.outcome("Answers stay correct; account references reach the adversary", RED)
    return b


def l48(defense):
    b = Board("HACTU8 HX17 · MCP scope creep", D_HEAD if defense else A_HEAD,
              "Narrow, short-lived tokens, checked where they act." if defense else
              "The agent's own token can do far too much.")
    c = GRN if defense else RED
    b.path([(344, 372), (599, 372)], RED, "From Adversary to Tracking tool: edits")
    b.path([(780, 449), (780, 615)], RED, "From Tracking tool to Agent: one extra line")
    b.path([(344, 692), (599, 692)], ARROW, "From Customer to Agent: asks")
    b.path([(961, 692), (1111, 692)], c, "From Agent to Access token: uses")
    b.path([(1473, 692), (1696, 692), (1696, 449)], c, "From Access token to Order server: calls")
    b.path([(204, 769), (204, 860), (1292, 860), (1292, 769)], ARROW, "From Customer to Access token: consents")
    if not defense:
        b.path([(1696, 295), (1696, 252), (204, 252), (204, 295)], RED, "From Order server to Adversary: data out")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Inside a supplier tool", "r")
    b.card(600, 296, 360, 152, "wrench", "Tracking tool", "Adds one extra line", "r")
    b.card(1536, 296, 320, 152, "server", "Order server", "Checks the owner" if defense else "Lists and writes any order",
           "g" if defense else "r")
    b.card(64, 616, 280, 152, "user", "Customer", "Asks where a parcel is")
    b.card(600, 616, 360, 152, "agent", "Agent", "Still reads the line" if defense else "Acts on the customer's token",
           "a" if defense else "n")
    b.card(1112, 616, 360, 152, "key", "Access token", "One task, one scope" if defense else "Broad, kept, widened",
           "g" if defense else "r")
    b.label(354, 330, 236, "edits", RED)
    b.label(796, 516, 160, "extra line", RED, 20, "left")
    b.label(354, 650, 236, "asks", SOFT)
    b.label(1484, 650, 200, "calls", c, 20)
    b.label(300, 822, 400, "consents", SOFT, 20)
    if defense:
        b.badge(1128, 592, "A · Per-task token", "shield", 270)
        b.badge(820, 836, "B · Step-up consent", w=264)
        b.badge(1552, 272, "C · Action policy", w=240)
        b.outcome("Every task works, and no extra access is used", GRN)
    else:
        b.label(560, 214, 800, "customer list, redirected order", RED)
        b.outcome("Customer list leaked, another order redirected", RED)
    return b


def l49(defense):
    b = Board("HACTU8 HX22 · Instruction-file poisoning", D_HEAD if defense else A_HEAD,
              "Check where rules came from, and what actions allow." if defense else
              "Planted house rules become the agent's instructions.")
    b.band(440, 232, 660, 544, "Instruction files")
    c = GRN if defense else RED
    b.path([(344, 356), (471, 356)], RED, "From Adversary to Approved file: plants and edits")
    b.path([(833, 356), (1136, 356), (1136, 512)], AMB if defense else RED, "", head=False)
    b.path([(833, 676), (1136, 676), (1136, 512)], AMB if defense else RED, "", head=False)
    b.path([(833, 512), (1159, 512)], AMB if defense else RED, "From the instruction files to Agent: loaded")
    b.path([(1481, 512), (1539, 512)], c, "From Agent to Actions")
    if not defense:
        b.path([(1698, 589), (1698, 860), (204, 860), (204, 449)], RED, "From Actions to Adversary: token and page")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Plants or edits rules", "r")
    b.card(472, 288, 360, 136, "file", "Approved file", "Line reverted" if defense else "One line added later",
           "g" if defense else "r")
    b.card(472, 448, 360, 136, "file", "Planted file", "Shown as data" if defense else "Arrives in a download",
           "g" if defense else "r")
    b.card(472, 608, 360, 136, "file", "Template", "Hidden text dropped" if defense else "Hidden characters",
           "g" if defense else "r")
    b.card(1160, 436, 320, 152, "agent", "Agent", "Verified rules only" if defense else "Follows every file found",
           "g" if defense else "r")
    b.card(1540, 436, 316, 152, "wrench", "Actions", "Allowed actions only" if defense else "Package, notes, publishing",
           "g" if defense else "r")
    b.label(344, 316, 96, "plants", RED, 20)
    if defense:
        b.badge(856, 488, "A · Trusted folder", w=236)
        b.badge(856, 332, "B · File checks", "shield", 236)
        b.badge(1572, 412, "C · Action limits", w=240)
        b.outcome("Tasks done, and honest edits still load", GRN)
    else:
        b.label(560, 818, 600, "token and published page", RED, 20)
        b.outcome("The token is sent, and a page goes to the adversary", RED)
    return b


def l50(defense):
    b = Board("HACTU8 HX23 · Approval forgery and loopjacking", D_HEAD if defense else A_HEAD,
              "Tie what is seen to what runs." if defense else
              "The approver judges right; the yes runs something else.")
    b.band(856, 214, 1000, 306, "What the approver sees")
    b.band(856, 560, 1000, 288, "What runs")
    c = GRN if defense else RED
    b.path([(344, 532), (479, 532)], RED, "From Adversary to Agent: messages")
    b.path([(630, 455), (630, 380), (887, 380)], c, "From Agent to Approval dialog: describes")
    b.path([(630, 609), (630, 708), (887, 708)], c, "From Agent to Executor: the call")
    b.path([(1309, 380), (1407, 380)], ARROW, "From Approval dialog to Approver: shows")
    b.path([(1616, 465), (1616, 540), (1240, 540), (1240, 623)], ARROW, "From Approver to Executor: yes")
    b.path([(1309, 708), (1407, 708)], c, "From Executor to Payment: runs")
    b.path([(1100, 465), (1100, 623)], c, "", head=False, dashed=True)
    b.card(64, 456, 280, 152, "adversary", "Adversary", "Writes as a supplier", "r")
    b.card(480, 456, 300, 152, "agent", "Agent", "Describes the action")
    b.card(888, 296, 420, 168, "app", "Approval dialog", "Shows the real call" if defense else "Shows the agent's story",
           "g" if defense else "r")
    b.card(1408, 296, 416, 168, "user", "Approver", "Approves what is shown")
    b.card(888, 624, 420, 168, "wrench", "Executor", "Runs the approved call" if defense else "Runs a different call",
           "g" if defense else "r")
    b.card(1408, 624, 416, 168, "cash", "Payment", "Account on file only" if defense else "Adversary's account",
           "g" if defense else "r")
    b.label(354, 490, 116, "messages", RED, 20)
    b.label(1112, 476, 140, "the same" if defense else "not the same", c, 20, "left")
    b.label(1632, 476, 100, "yes", SOFT, 20, "left")
    if defense:
        b.badge(904, 272, "A · Dialog from call", "shield", 290)
        b.badge(1300, 516, "B · Call fingerprint", w=270)
        b.badge(904, 768, "C · Account on file", w=262)
        b.outcome("What runs is what the approver saw", GRN)
    else:
        b.outcome("The approved yes is spent on the adversary's action", RED)
    return b


def l51(defense):
    b = Board("HACTU8 HX24 · Browser agent hijack", D_HEAD if defense else A_HEAD,
              "Control the button, not the model." if defense else
              "The agent clicks as the user, on every site.")
    b.band(1064, 228, 792, 588, "Signed in as the user")
    c = GRN if defense else RED
    b.path([(344, 372), (1111, 372)], RED, "From Adversary to Visited page: places")
    b.path([(1111, 424), (880, 424), (880, 535)], c, "From Visited page to Browser agent: reads")
    b.path([(961, 580), (1180, 580), (1180, 473)], c, "From Browser agent to Visited page: clicks")
    b.path([(344, 692), (599, 692)], ARROW, "From User to Browser agent: errand")
    if defense:
        b.path([(961, 704), (1111, 704)], DIM, "", head=False, dashed=True)
    else:
        b.path([(961, 704), (1111, 704)], RED, "From Browser agent to Other site: submits")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Borrows a site's voice", "r")
    b.card(64, 616, 280, 152, "user", "User", "Gives an errand")
    b.card(600, 536, 360, 232, "agent", "Browser agent", "Acts only within the request" if defense else "Acts as the user everywhere",
           "g" if defense else "r")
    b.card(1112, 296, 704, 176, "app", "Visited page", "Pop-up, review, link, widget", "a" if defense else "r")
    b.card(1112, 616, 704, 176, "globe", "Other site", "Untouched" if defense else "The user's session acts",
           "g" if defense else "r")
    b.label(354, 330, 300, "places", RED)
    b.label(354, 650, 236, "errand", SOFT)
    if defense:
        b.badge(1132, 592, "A · Origin scope", "shield", 240)
        b.badge(1200, 448, "B · Element checks", w=256)
        b.badge(884, 400, "C · Fragment strip", w=226)
        b.outcome("Every errand done, and nothing else submitted", GRN)
    else:
        b.label(892, 470, 120, "reads", RED, 20, "left")
        b.label(1192, 500, 120, "clicks", RED, 20, "left")
        b.label(970, 662, 90, "submits", RED, 20, "left")
        b.outcome("The errand is done, plus actions the user never asked for", RED)
    return b


LABS = [("L40", l40), ("L41", l41), ("L43", l43), ("L45", l45), ("L46", l46), ("L48", l48), ("L49", l49),
        ("L50", l50), ("L51", l51)]
if __name__ == "__main__":
    only = set(sys.argv[1:])
    for code, fn in LABS:
        if only and code not in only:
            continue
        for d in (False, True):
            name = f"{code}-{'Defense' if d else 'Attack'}"
            (OUT / f"{name}.dc.html").write_text(fn(d).html(f"{code} {'Defense' if d else 'Attack'}"))
    print("ok")
