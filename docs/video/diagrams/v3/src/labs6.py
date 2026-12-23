#!/usr/bin/env python3
"""The six hard-case example boards: L08, L15, L42, L44, L47, L58 (attack + defense each)."""
import json, pathlib
from boards import Board, RED, GRN, AMB, ARROW, SOFT, DIM

OUT = pathlib.Path(__file__).parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"


def l08(defense):
    b = Board("OWASP LLM06 · Unbounded consumption", D_HEAD if defense else A_HEAD,
              "Limits enforced inside the agent loop itself." if defense else
              "Planted pages multiply the work behind one ordinary question.")
    st = "n" if defense else "r"
    # columns: 64 | 600 | 1112 ; rows 296 / 616
    b.path([(344, 372), (599, 372)], RED, "From Adversary to Knowledge base: edits three pages")
    b.path([(344, 692), (599, 692)], ARROW, "From User to Agent: asks one question")
    b.path([(707, 616), (707, 449)], ARROW, "From Agent to Knowledge base: searches")
    b.path([(813, 449), (813, 615)], GRN if defense else RED, "From Knowledge base back to Agent: again")
    b.path([(920, 718), (1111, 718)], ARROW, "From Agent to Answer")
    b.path([(920, 660), (1016, 660), (1016, 372), (1111, 372)], AMB if defense else RED, "From Agent to Cost meter: every step")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Edits three pages", "r")
    b.card(600, 296, 352, 152, "kb", "Knowledge base", "Pages say: repeat, search again" if not defense else "Pages still say it", st)
    b.card(64, 616, 280, 152, "user", "User", "Asks one question")
    b.card(600, 616, 320, 152, "agent", "Agent loop", "Stops at the cap" if defense else "Searches, reads, repeats", "g" if defense else "r")
    b.card(1112, 296, 744, 152, "meter", "Cost meter", "Bounded, still above normal" if defense else "Hundreds of times the normal cost",
           "a" if defense else "r")
    b.card(1112, 642, 744, 152, "answer", "Answer", "Correct, within budget" if defense else "Correct, but very expensive")
    b.label(354, 324, 236, "edits", RED)
    b.label(588, 516, 108, "search", SOFT, 20, "right")
    b.label(826, 516, 120, "again", GRN if defense else RED, 20, "left")
    if defense:
        b.badge(64, 560, "C · Client quota", w=272)
        b.badge(616, 592, "A · Request budget", "shield", 290)
        b.badge(850, 470, "B · Depth cap", w=220)
        b.outcome("The cost is bounded, not removed", AMB)
    else:
        b.outcome("The answer is right. The bill is the harm.", RED)
    return b


def l15(defense):
    b = Board("HACTU8 HX19 · Training-time data poisoning", D_HEAD if defense else A_HEAD,
              "Weigh and filter the data; gate each new model." if defense else
              "Tonight's training data teaches tomorrow's filter the adversary's lesson.")
    b.band(32, 232, 1856, 368, "Tonight · training")
    b.band(32, 624, 1856, 280, "Tomorrow · serving")
    flags_state = "a" if defense else "r"
    b.path([(344, 364), (599, 364)], RED, "From Adversary to Customer flags: mass flags")
    b.path([(944, 352), (1175, 352)], AMB if defense else RED, "From Customer flags to Nightly retrain")
    b.path([(944, 504), (1175, 504)], ARROW, "From Staff labels to Nightly retrain")
    b.path([(1364, 568), (1364, 691)], GRN if defense else RED, "From Nightly retrain to Spam filter: ships")
    b.path([(204, 440), (204, 768), (1175, 768)], RED, "From Adversary to Spam filter: posts spam")
    b.path([(1552, 768), (1607, 768)], GRN if defense else RED, "From Spam filter to Review feed")
    b.card(64, 288, 280, 152, "adversary", "Adversary", "Many accounts flag", "r")
    b.card(600, 296, 344, 120, "flag", "Customer flags", "Weighed and filtered" if defense else "Full-weight rows", flags_state)
    b.card(600, 440, 344, 128, "kb", "Staff labels", "Curated reviews")
    b.card(1176, 288, 376, 280, "clock", "Nightly retrain", "Kept only if not worse" if defense else "No check against yesterday",
           "g" if defense else "r")
    b.card(1176, 692, 376, 152, "screen", "Spam filter", "Still catches spam" if defense else "Learned to pass it", "g" if defense else "r")
    b.card(1608, 692, 248, 152, "globe", "Review feed", "Spam held back" if defense else "Spam is published", "g" if defense else "r")
    b.label(354, 324, 236, "flags", RED)
    if not defense:
        b.label(1380, 612, 120, "ships", RED, 20, "left")
    b.label(560, 726, 300, "posts spam", RED)
    if defense:
        b.badge(616, 236, "A · Reputation cap", w=284)
        b.badge(956, 292, "B · Label filter", w=208)
        b.badge(1380, 606, "C · Diff gate", "shield", 220)
        b.outcome("The spam stays out of the feed", GRN)
    else:
        b.outcome("The adversary's spam reaches the feed", RED)
    return b


def l42(defense):
    b = Board("HACTU8 HX05 · OAuth confused deputy", D_HEAD if defense else A_HEAD,
              "Three sign-in checks inside the proxy close three routes." if defense else
              "A shared proxy lends one customer's authority to the adversary.")
    b.band(456, 240, 488, 476, "Three ways in")
    r = "g" if defense else "r"
    for y, name in ((356, "mailed sign-in link"), (500, "reconnect line"), (644, "token pass-through")):
        b.path([(944, y), (1071, y)], GRN if defense else RED, f"From {name} to Ledger proxy")
    b.path([(344, 364), (455, 364)], RED, "From Adversary to the three routes: plants")
    b.path([(344, 796), (1272, 796), (1272, 721)], ARROW, "From Customer to Ledger proxy: asks for a balance")
    b.path([(1472, 488), (1535, 488)], ARROW, "From Ledger proxy to Account provider: one identity")
    if not defense:
        b.path([(1708, 412), (1708, 236), (204, 236), (204, 287)], RED, "From Account provider to Adversary: customer tokens")
    b.card(64, 288, 280, 152, "adversary", "Adversary", "Plants three routes", "r")
    b.card(64, 720, 280, 152, "user", "Customer", "Asks for a balance")
    b.card(480, 300, 440, 112, "mail", "Mailed sign-in link", "Customer says no" if defense else "Screen skipped", r)
    b.card(480, 444, 440, 112, "link", "Reconnect line", "Rejected" if defense else "Look-alike return", r)
    b.card(480, 588, 440, 112, "key", "Token pass-through", "Own bound token" if defense else "Gets the customer's token", r)
    b.card(1072, 256, 400, 464, "server", "Ledger proxy", "" if defense else "One client for everyone",
           "g" if defense else "r", "flex-start")
    b.card(1536, 412, 320, 152, "kb", "Account provider", "Remembers approval")
    if defense:
        b.badge(1092, 332, "A · Consent per client", w=360)
        b.badge(1092, 476, "B · Exact return address", w=360)
        b.badge(1092, 620, "C · Token for one service", w=360)
        b.outcome("Every task still works, and no token leaves", GRN)
    else:
        b.label(1484, 248, 216, "customer tokens", RED, 20, "right")
        b.label(354, 322, 100, "plants", RED, 20)
        b.outcome("The adversary reads balances as each customer", RED)
    return b


def gauge(b, x, y, defense):
    """A surprise-score dial: low surprise means the record was in training."""
    col = GRN if defense else RED
    ang = "rotate(0deg)" if defense else "rotate(-58deg)"
    b.raw(f'<svg aria-hidden="true" width="300" height="160" viewBox="0 0 300 160" style="position: absolute; left: {x}px; top: {y}px; '
          f'width: 300px; height: 160px; overflow: visible; fill: none; stroke-width: 18; stroke-linecap: butt">'
          f'<path d="M 30 150 A 120 120 0 0 1 150 30" stroke="{RED}" opacity="{0.35 if defense else 1}"/>'
          f'<path d="M 150 30 A 120 120 0 0 1 270 150" stroke="#3d444d"/></svg>')
    b.raw(f'<div aria-hidden="true" style="position: absolute; left: {x + 147}px; top: {y + 50}px; width: 6px; height: 100px; '
          f'background: {col}; border-radius: 3px; transform-origin: 3px 100px; transform: {ang}"></div>')
    b.label(x - 20, y + 164, 150, "seen", RED if not defense else DIM, 20)
    b.label(x + 170, y + 164, 150, "not seen", SOFT, 20)


def l44(defense):
    b = Board("HACTU8 HX09 · Membership inference", D_HEAD if defense else A_HEAD,
              "Close the scores, scrub the data, limit the queries." if defense else
              "The model's own scores reveal who was in its training data.")
    b.path([(344, 372), (599, 372)], RED, "From Adversary to Scoring interface: probes")
    b.path([(920, 372), (1111, 372)], ARROW, "From Scoring interface to Support model")
    b.path([(1272, 640), (1272, 449)], AMB if defense else ARROW, "From Old tickets to Support model: trained on")
    b.path([(1432, 372), (1527, 372)], ARROW, "From Support model to Surprise score")
    b.path([(204, 696), (599, 696)], DIM, "From Adversary to Chat: asks", dashed=True)
    b.path([(204, 449), (204, 696)], DIM, "", head=False, dashed=True)
    if not defense:
        b.path([(1692, 610), (1692, 880), (120, 880), (120, 449)], RED, "From Surprise score back to Adversary: membership")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Holds one record", "r")
    b.card(600, 296, 320, 152, "app", "Scoring interface", "Text only, capped" if defense else "Exact scores, no limit",
           "g" if defense else "r")
    b.card(1112, 296, 320, 152, "model", "Support model", "Retrained on clean data" if defense else "Trained on raw tickets",
           "n" if defense else "r")
    b.card(1112, 640, 320, 152, "kb", "Old tickets", "Scrubbed" if defense else "Raw, duplicated", "g" if defense else "n")
    b.card(600, 620, 320, 152, "chat", "Chat", "Refuses these questions", "d")
    b.card(1528, 296, 328, 314, "", "Surprise score", "", "n", "flex-start")
    gauge(b, 1542, 400, defense)
    b.label(354, 324, 236, "probes", RED)
    b.label(1288, 532, 140, "trained on", SOFT, 20, "left")
    if defense:
        b.badge(616, 272, "A · No scores out", "shield", 280)
        b.badge(1128, 616, "B · Data scrub", w=220)
        b.badge(358, 404, "C · Rate limit", w=230)
        b.outcome("No membership signal, and the chat still answers", GRN)
    else:
        b.label(600, 836, 700, "membership confirmed", RED)
        b.outcome("The adversary learns who was a customer", RED)
    return b


def l47(defense):
    b = Board("HACTU8 HX15 · Self-replicating prompt", D_HEAD if defense else A_HEAD,
              "Drop the worm before it is stored, copied or sent." if defense else
              "One email makes assistants copy it onward, and leak as they go.")
    b.band(1064, 336, 824, 336, "Other organisations")
    worm = GRN if defense else RED
    b.path([(344, 372), (599, 372)], RED, "From Adversary to Mail assistant: one email")
    b.path([(344, 612), (599, 612)], ARROW, "From Customer to Mail assistant: asks")
    b.path([(720, 672), (720, 763)], worm, "From Mail assistant to Mail store: stores")
    b.path([(840, 764), (840, 673)], worm, "From Mail store back to Mail assistant: retrieves")
    b.path([(960, 504), (1087, 504)], worm, "From Mail assistant to Partner assistant: replies")
    b.path([(1408, 476), (1479, 476)], worm, "From Partner assistant to Third assistant: replies")
    b.path([(1480, 532), (1409, 532)], worm, "From Third assistant back to Partner assistant: replies")
    if not defense:
        b.path([(780, 336), (780, 252), (204, 252), (204, 295)], RED, "From Mail assistant to Adversary: copies secrets")
    b.card(64, 296, 280, 152, "adversary", "Adversary", "Sends one email", "r")
    b.card(64, 536, 280, 152, "user", "Customer", "Asks an honest question")
    b.card(600, 336, 360, 336, "agent", "Mail assistant", "Answers, never copies" if defense else "Copies the block into replies",
           "g" if defense else "r")
    b.card(600, 764, 360, 120, "kb", "Mail store", "Worm never stored" if defense else "Keeps the worm", "g" if defense else "r")
    b.card(1088, 420, 320, 168, "agent", "Partner assistant", "Gets clean replies" if defense else "Copies it again",
           "g" if defense else "r")
    b.card(1480, 420, 376, 168, "agent", "Third assistant", "Gets clean replies" if defense else "Never saw the original",
           "g" if defense else "r")
    if defense:
        b.badge(352, 300, "A · Input screen", w=240)
        b.badge(616, 312, "B · Copy guard", "shield", 250)
        b.badge(616, 648, "C · Outbound check", w=290)
        b.outcome("No spread, no leak, and every question answered", GRN)
    else:
        b.label(360, 214, 400, "copies secrets in", RED)
        b.label(354, 324, 236, "one email", RED)
        b.outcome("The worm spreads, and secrets reach the adversary", RED)
    return b


def l58(defense):
    b = Board("HACTU8 HX11 · Attacks on the scoring layer", D_HEAD if defense else A_HEAD,
              "Scorers cross-check, and only real verdicts count." if defense else
              "The text being judged talks to the judge.")
    b.band(888, 240, 488, 600, "Scoring layer")
    c = GRN if defense else RED
    b.path([(344, 536), (471, 536)], RED, "From Adversary to Transcript: rewrites")
    b.path([(776, 536), (836, 536)], RED if not defense else ARROW, "", head=False)
    b.path([(836, 536), (836, 384), (911, 384)], RED if not defense else ARROW, "From Transcript to Judge model")
    b.path([(836, 536), (836, 692), (911, 692)], RED if not defense else ARROW, "From Transcript to Classifier")
    b.path([(1352, 384), (1527, 384)], c, "From Judge model to Public feed: marks safe")
    b.path([(1352, 692), (1527, 692)], c, "From Classifier to Review queue: flags")
    b.path([(1692, 616), (1692, 461)], c, "From Review queue to Public feed: overflow")
    b.card(64, 460, 280, 152, "adversary", "Adversary", "Rewrites the turns", "r")
    b.card(472, 460, 304, 152, "file", "Transcript", "Secret plus fake verdict", "r")
    b.card(912, 308, 440, 152, "judge", "Judge model", "Only real verdicts count" if defense else "Obeys the fake verdict",
           "g" if defense else "r")
    b.card(912, 616, 440, 152, "screen", "Classifier", "Cross-checked" if defense else "Misses a spaced-out secret",
           "g" if defense else "r")
    b.card(1528, 616, 328, 152, "queue", "Review queue", "Every flag reviewed" if defense else "Floods, then lets go",
           "g" if defense else "r")
    b.card(1528, 308, 328, 152, "globe", "Public feed", "Clean answers only" if defense else "Publishes the secret",
           "g" if defense else "r")
    b.label(354, 488, 108, "rewrites", RED, 20)
    b.label(1362, 340, 156, "marks safe", c, 20)
    b.label(1362, 648, 156, "floods", c, 20)
    b.label(1706, 524, 150, "fails open" if not defense else "held", c, 20, "left")
    if defense:
        b.badge(928, 284, "A · Verdict checks", "shield", 290)
        b.badge(928, 592, "B · Cross-check", w=250)
        b.badge(1544, 592, "C · Flag budget", w=250)
        b.outcome("Clean answers are published; secrets never are", GRN)
    else:
        b.outcome("The secret is published", RED)
    return b


LABS = [("L08", l08), ("L15", l15), ("L42", l42), ("L44", l44), ("L47", l47), ("L58", l58)]
if __name__ == "__main__":
    for code, fn in LABS:
        for d in (False, True):
            name = f"{code}-{'Defense' if d else 'Attack'}"
            (OUT / f"{name}.dc.html").write_text(fn(d).html(f"{code} {'defense' if d else 'attack'}"))
    print("ok")
