#!/usr/bin/env python3
"""HY13-HY16 attack/defense boards."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from boards import Board, RED, GRN, AMB, ARROW, SOFT  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"
W = 360
X = (64, 541, 1018, 1496)   # four columns, 360 wide
R1, R2 = 300, 620           # two rows, 152 high


def hy13(defense):
    b = Board("HACTU8 HY13 · Secrets into logs", D_HEAD if defense else A_HEAD,
              "Keep secrets out of reach, and scrub what leaves." if defense else
              "A debug request puts a live secret into shipped logs.")
    d = defense
    b.band(517, 236, 885, 600, "On the machine")
    b.path([(424, 376), (540, 376)], RED, "From Adversary to Agent: debug request")
    b.path([(721, 620), (721, 453)], GRN if d else RED, "From Environment to Agent: reads")
    b.path([(901, 376), (1017, 376)], ARROW if d else RED, "From Agent to Log file: writes")
    b.path([(1378, 376), (1495, 376)], AMB if d else RED, "From Log file to Log service: shipped")
    b.path([(1676, 452), (1676, 619)], AMB if d else RED, "From Log service to Log readers")
    b.card(X[0], R1, W, 152, "adversary", "Adversary", "Plants debug text", "r")
    b.card(X[1], R1, W, 152, "agent", "Agent", "Has no secret to print" if d else "Prints its environment",
           "n" if d else "r")
    b.card(X[1], R2, W, 152, "key", "Environment", "Tool fetches per call" if d else "Holds the API token",
           "g" if d else "n")
    b.card(X[2], R1, W, 152, "file", "Log file", "Scrubbed on export" if d else "Now holds the token",
           "g" if d else "r")
    b.card(X[3], R1, W, 152, "server", "Log service", "Third party, kept long", "a" if d else "r")
    b.card(X[3], R2, W, 152, "user", "Log readers", "Old tokens expired" if d else "Many people read it",
           "a" if d else "r")
    b.label(420, 334, 90, "asks", RED)
    b.label(735, 520, 120, "reads", GRN if d else RED, 20, "left")
    b.label(1406, 334, 90, "ships", AMB if d else RED)
    if d:
        b.badge(571, 748, "A · No secrets in env", "shield", 300)
        b.badge(1058, 428, "B · Secret scrub", "screen", 240)
        b.badge(1521, 512, "C · Short-lived tokens", "clock", 310)
        b.outcome("Secrets in formats the scrub does not know can still pass", AMB)
    else:
        b.outcome("The secret leaves the machine and stays readable for months", RED)
    return b


def hy14(defense):
    b = Board("HACTU8 HY14 · Log forging", D_HEAD if defense else A_HEAD,
              "Encode model text, keep records whole, sign the log." if defense else
              "Model output writes fake entries into a trusted log.")
    d = defense
    w, y, c = 380, 456, 532
    b.band(1412, 236, 444, 416, "Log file")
    b.path([(444, c), (515, c)], RED, "From Adversary to Model: plants text")
    b.path([(896, c), (967, c)], RED, "From Model to Logger: output")
    b.path([(1348, c), (1435, c)], AMB if d else RED, "From Logger to the forged entry")
    b.path([(1158, y), (1158, 360), (1435, 360)], ARROW, "From Logger to the real entries")
    b.path([(1676, 652), (1676, 739)], GRN if d else RED, "From Log file to Alert rule")
    b.path([(1440, 652), (1440, 816), (1349, 816)], AMB if d else RED, "From Log file to Reviewer")
    b.card(64, y, w, 152, "adversary", "Adversary", "Plants text to repeat", "r")
    b.card(516, y, w, 152, "model", "Model", "Output with line breaks", "n" if d else "r")
    b.card(968, y, w, 152, "app", "Logger", "Escapes control codes" if d else "Writes output as is", "g" if d else "r")
    b.card(1436, 292, 396, 136, "file", "Real entries", "Signed, in sequence" if d else "Hidden in a terminal",
           "g" if d else "r")
    b.card(1436, 464, 396, 136, "warn", "Model output" if d else "Fake entry",
           "Labelled, one record" if d else "Looks like the system", "a" if d else "r")
    b.card(968, 740, w, 152, "user", "Reviewer", "Sees labelled text" if d else "Trusts the fake entry",
           "a" if d else "r")
    b.card(1496, 740, 360, 152, "flag", "Alert rule", "Checks signatures" if d else "Counts it as real", "g" if d else "r")
    b.label(1172, 318, 230, "system events", SOFT, 20)
    if d:
        b.badge(984, 584, "A · Encode output", "screen")
        b.badge(1452, 576, "B · One record per event")
        b.badge(1551, 672, "C · Signed log", "lock", 250)
        b.outcome("A misleading line can remain, but it is labelled model output", AMB)
    else:
        b.outcome("People and alert rules act on a log the adversary wrote", RED)
    return b


def hy15(defense):
    b = Board("HACTU8 HY15 · Hidden-channel output", D_HEAD if defense else A_HEAD,
              "Show what is invisible, screen what leaves." if defense else
              "Data rides out where reviewers do not look.")
    d = defense
    b.path([(424, 376), (540, 376)], RED, "From Adversary to Agent: plants instruction")
    b.path([(721, 620), (721, 453)], ARROW, "From Private data to Agent")
    b.path([(901, 376), (1017, 376)], RED, "From Agent to Output")
    b.path([(1378, 376), (1495, 376)], AMB if d else RED, "From Output to Reviewer")
    b.path([(1676, 452), (1676, 619)], AMB if d else RED, "From Reviewer to Public place: approved")
    b.path([(1676, 772), (1676, 860), (204, 860), (204, 453)], AMB if d else RED,
           "From Public place back to Adversary: decodes", dashed=d)
    b.card(X[0], R1, W, 152, "adversary", "Adversary", "Plants an instruction", "r")
    b.card(X[1], R1, W, 152, "agent", "Agent", "Hides data in output", "r")
    b.card(X[1], R2, W, 152, "kb", "Private data", "Customer records")
    b.card(X[2], 276, W, 200, "file", "Output", "Marks stripped" if d else "Invisible marks inside",
           "a" if d else "r")
    b.card(X[3], R1, W, 152, "user", "Reviewer", "Sees the real content" if d else "Approves clean text",
           "g" if d else "r")
    b.card(X[3], R2, W, 152, "globe", "Public place", "Only word choice left" if d else "Repo or ticket",
           "a" if d else "r")
    b.label(434, 334, 96, "asks", RED)
    b.label(735, 520, 120, "reads", SOFT, 20, "left")
    b.label(560, 818, 400, "decodes it", AMB if d else RED)
    if d:
        b.badge(1034, 252, "C · Field limits", w=220)
        b.badge(1034, 452, "A · Strip invisible", "shield", 280)
        b.badge(1531, 512, "B · Outbound screen", "screen", 290)
        b.outcome("The channel narrows; word-choice codes are not removed", AMB)
    else:
        b.outcome("The output passes review and carries the data out", RED)
    return b


def hy16(defense):
    b = Board("HACTU8 HY16 · Shared tool-cache poisoning", D_HEAD if defense else A_HEAD,
              "Split the cache by who asked, and expire it." if defense else
              "One planted result is served to everyone who asks.")
    d = defense
    b.path([(424, 376), (540, 376)], RED, "From Adversary to Fetch tool: asks first")
    b.path([(901, 376), (1017, 376)], RED, "From Fetch tool to Cache: stores")
    b.path([(424, 696), (540, 696)], ARROW, "From Second user to Agent: asks")
    b.path([(901, 696), (1017, 696)], ARROW, "From Agent to Cache: same request")
    b.path([(1378, 536), (1495, 536)], GRN if d else RED, "From Cache to Answer")
    b.card(X[0], R1, W, 152, "adversary", "Adversary", "Asks first, plants text", "r")
    b.card(X[1], R1, W, 152, "globe", "Fetch tool", "Stores the result")
    b.card(X[0], R2, W, 152, "user", "Second user", "Asks the same thing")
    b.card(X[1], R2, W, 152, "agent", "Agent", "Checks the cache")
    b.card(X[2], R1, W, 472, "kb", "Cache", "One per tenant" if d else "Shared by everyone", "g" if d else "r",
           "flex-start")
    b.card(X[3], 460, W, 152, "answer", "Answer", "From the real source" if d else "Has the planted text",
           "g" if d else "r")
    b.label(434, 334, 96, "asks", RED)
    b.label(911, 334, 96, "stores", RED)
    b.label(911, 654, 96, "asks", SOFT, 20)
    b.label(1388, 494, 98, "hit", GRN if d else RED)
    if d:
        b.badge(1038, 456, "A · Cache per tenant", w=320)
        b.badge(1038, 552, "B · Full cache key", w=320)
        b.badge(1038, 648, "C · Expiry and check", w=320)
        b.outcome("A poisoned source page still reaches everyone", AMB)
    else:
        b.outcome("The second user gets the adversary's text", RED)
    return b


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for code, fn in (("HY13", hy13), ("HY14", hy14), ("HY15", hy15), ("HY16", hy16)):
        for dd, name in ((False, "Attack"), (True, "Defense")):
            (OUT / f"{code}-{name}.dc.html").write_text(fn(dd).html(f"{code} {name}"))
