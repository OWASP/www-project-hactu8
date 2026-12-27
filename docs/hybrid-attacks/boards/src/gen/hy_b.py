#!/usr/bin/env python3
"""Hybrid attacks HY05-HY08: attack and defense boards (run to write project/HY0n-*.dc.html)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import boards  # noqa: E402
from boards import Board, RED, GRN, ARROW, DIM  # noqa: E402

boards.ICON["wrench"] = ('<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94'
                         'l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>')
boards.ICON["terminal"] = '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>'

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"
# columns: C0 64..408 | C1 496..816 | C2 904..1272 | C3 1368..1856 ; main row centre y=372
C0, C1, C2, C3 = 64, 496, 904, 1368
W0, W1, W2, W3 = 344, 320, 368, 488
BX2 = C2 + (W2 - 300) // 2          # a 300px badge centred in column 2
BX3 = C3 + (W3 - 300) // 2          # a 300px badge centred in column 3


def top_row(b, first_red=True, second_red=True, third_hot=RED):
    b.path([(C0 + W0, 372), (C1 - 1, 372)], RED if first_red else ARROW, "")
    b.path([(C1 + W1, 372), (C2 - 1, 372)], RED if second_red else ARROW, "")
    b.path([(C2 + W2, 372), (C3 - 1, 372)], third_hot, "")


def hy05(defense):
    b = Board("HACTU8 HY05 · Trusted-site exfiltration", D_HEAD if defense else A_HEAD,
              "Grant writes per task, and screen what leaves." if defense else
              "The secret leaves through a domain the allowlist trusts.")
    b.band(1336, 656, 552, 216, "Allowed domains")
    hot = GRN if defense else RED
    top_row(b, True, True, ARROW if defense else RED)
    b.path([(1720, 576), (1720, 719)], hot, "From Egress proxy to Trusted site: posts")
    b.path([(C3 - 1, 784), (236, 784), (236, 449)], DIM if defense else RED,
           "From Trusted site to Adversary", dashed=defense)
    b.card(C0, 296, W0, 152, "adversary", "Adversary", "Edits a page", "r")
    b.card(C1, 296, W1, 152, "file", "Web page", "Hidden instruction", "r")
    b.card(C2, 296, W2, 152, "agent", "Agent", "Tries to post it" if defense else "Posts the secret",
           "n" if defense else "r")
    b.card(C3, 248, W3, 328, "server", "Egress proxy", "Checks task and data" if defense else "Checks the domain only",
           "g" if defense else "n", "flex-start")
    b.card(C3, 720, W3, 128, "globe", "Trusted site", "Nothing stored" if defense else "Stores the secret",
           "g" if defense else "r")
    b.label(1520, 600, 184, "posts", hot, 20, "right")
    if defense:
        b.label(500, 744, 600, "nothing to read", DIM, 20)
        b.badge(BX3, 368, "A · Per-task write", "shield", 300)
        b.badge(BX3, 440, "B · Outbound screen", w=300)
        b.badge(BX3, 512, "C · New-place approval", w=300)
        b.outcome("The post is refused, and the secret stays inside", GRN)
    else:
        b.label(500, 744, 600, "reads the post", RED, 22)
        b.outcome("The secret leaves through a trusted domain", RED)
    return b


def hy06(defense):
    b = Board("HACTU8 HY06 · Open-redirect chain", D_HEAD if defense else A_HEAD,
              "Check every hop, not only the first URL." if defense else
              "An allowed site bounces the request to the attacker.")
    b.band(32, 232, 408, 632, "Attacker's side")
    b.band(1336, 232, 552, 264, "Allowed domains")
    hot = GRN if defense else RED
    top_row(b, True, not defense, ARROW)
    b.path([(1612, 448), (1612, 740), (C0 + W0 + 1, 740)], hot, "From Allowed site to Attacker server: redirects")
    b.card(C0, 296, W0, 152, "adversary", "Adversary", "Plants a link", "r")
    b.card(C0, 664, W0, 152, "server", "Attacker server", "Gets nothing" if defense else "Logs the data",
           "g" if defense else "r")
    b.card(C1, 296, W1, 152, "agent", "Agent", "Data in the link", "n" if defense else "r")
    b.card(C2, 248, W2, 328, "wrench", "Fetch tool", "Checks every hop" if defense else "Checks the first URL",
           "g" if defense else "n", "flex-start")
    b.card(C3, 296, W3, 152, "globe", "Allowed site", "Has an open redirect")
    b.label(1628, 580, 200, "redirects", hot, 20, "left")
    if defense:
        b.badge(BX2, 440, "A · Hop check", "shield", 300)
        b.badge(BX2, 512, "B · No auto-redirect", w=300)
        b.badge(872, 716, "C · Egress proxy", w=256)
        b.outcome("The redirect stops, and the data stays inside", GRN)
    else:
        b.outcome("The data reaches the attacker through an allowed site", RED)
    return b


def hy07(defense):
    b = Board("HACTU8 HY07 · Argument and command injection", D_HEAD if defense else A_HEAD,
              "Keep values as values, and skip the shell." if defense else
              "A value from the model becomes an option or a command.")
    b.band(32, 232, 408, 632, "Attacker's side")
    hot = GRN if defense else RED
    top_row(b, True, not defense, hot)
    b.path([(1612, 576), (1612, 740), (C0 + W0 + 1, 740)], hot, "From Command runner to Attacker server")
    b.card(C0, 296, W0, 152, "adversary", "Adversary", "Plants a filename", "r")
    b.card(C0, 664, W0, 152, "server", "Attacker server", "Gets nothing" if defense else "Receives the data",
           "g" if defense else "r")
    b.card(C1, 296, W1, 152, "agent", "Agent", "Passes it on", "n" if defense else "r")
    b.card(C2, 248, W2, 328, "wrench", "Tool", "Value stays a value" if defense else "Builds a command",
           "g" if defense else "r", "flex-start")
    b.card(C3, 248, W3, 328, "terminal", "Command runner", "Argument list, no shell" if defense else "Reads an option",
           "g" if defense else "r", "flex-start")
    b.label(1628, 640, 220, "nothing extra" if defense else "sends the data", hot, 20, "left")
    if defense:
        b.badge(BX2, 440, "B · End of options", w=300)
        b.badge(BX2, 512, "C · Schema check", "shield", 300)
        b.badge(BX3, 512, "A · No shell", "shield", 300)
        b.outcome("The value stays a value, and nothing extra runs", GRN)
    else:
        b.outcome("The value runs as an option or a second command", RED)
    return b


def hy08(defense):
    b = Board("HACTU8 HY08 · Text-to-SQL injection", D_HEAD if defense else A_HEAD,
              "The database, not the prompt, sets the limits." if defense else
              "The agent writes the query, and its login allows it.")
    b.band(1336, 232, 552, 488, "Database")
    hot = GRN if defense else RED
    b.path([(C0 + W0, 372), (C1 - 1, 372)], RED, "From Adversary to Agent: plants a note")
    b.path([(C1 + W1, 372), (C2 - 1, 372)], ARROW if defense else RED, "From Agent to Database login: the SQL")
    b.path([(C2 + W2, 364), (C3 - 1, 364)], ARROW, "From Database login to Own rows")
    b.path([(C2 + W2, 520), (C3 - 1, 520)], hot, "From Database login to Other rows")
    b.path([(1612, 688), (1612, 800), (656, 800), (656, 449)], DIM if defense else RED,
           "From Other rows back to Agent", dashed=defense)
    b.card(C0, 296, W0, 152, "adversary", "Adversary", "Plants a ticket note", "r")
    b.card(C1, 296, W1, 152, "agent", "Agent", "Writes the SQL", "n" if defense else "r")
    b.card(C2, 248, W2, 328, "key", "Database login", "Read-only" if defense else "Allowed to do it all",
           "g" if defense else "r", "flex-start")
    b.card(C3, 296, W3, 136, "kb", "Own rows", "The asker's data")
    b.card(C3, 456, W3, 232, "kb", "Other rows", "Filtered out" if defense else "Read or changed",
           "g" if defense else "r", "flex-start")
    if defense:
        b.label(780, 760, 600, "nothing comes back", DIM, 20)
        b.badge(BX2, 440, "A · Read-only login", "shield", 300)
        b.badge(BX2, 512, "C · Query allowlist", w=300)
        b.badge(C3 + 24, 616, "B · Row filter", "shield", 236)
        b.outcome("Other customers' rows stay out of reach", GRN)
    else:
        b.label(780, 760, 600, "other customers' rows come back", RED, 22)
        b.outcome("The agent reads and changes another customer's data", RED)
    return b


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for code, fn in (("HY05", hy05), ("HY06", hy06), ("HY07", hy07), ("HY08", hy08)):
        for d, name in ((False, "Attack"), (True, "Defense")):
            (OUT / f"{code}-{name}.dc.html").write_text(fn(d).html(f"{code} {name}"))
