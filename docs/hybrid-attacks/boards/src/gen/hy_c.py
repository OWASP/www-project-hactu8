#!/usr/bin/env python3
"""HY09-HY12 hybrid-attack boards (attack + defense each)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import boards  # noqa: E402
from boards import Board, RED, GRN, AMB, ARROW, SOFT, DIM  # noqa: E402

boards.ICON["folder"] = '<path d="M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>'
boards.ICON["gear"] = ('<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1'
                       'M4.9 19.1L7 17M17 7l2.1-2.1"/>')
boards.ICON["terminal"] = '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M12 15h5"/>'
boards.ICON["package"] = '<path d="M12 2l9 5v10l-9 5-9-5V7z"/><path d="M3 7l9 5 9-5M12 12v10"/>'

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"


def hy09(defense):
    b = Board("HACTU8 HY09 · Path traversal", D_HEAD if defense else A_HEAD,
              "Keep the file tool inside the workspace." if defense else
              "A crafted path or link leads the file tool out.")
    bad = GRN if defense else RED
    b.band(776, 224, 504, 600, "Workspace")
    b.path([(324, 356), (419, 356)], RED, "From Adversary to Agent: injects")
    b.path([(700, 356), (807, 356)], RED if not defense else ARROW, "From Agent to File tool: asks")
    b.path([(1030, 580), (1030, 655)], ARROW, "From File tool to Project files: allowed")
    b.path([(1252, 356), (1439, 356)], bad, "From File tool to Private key: climbs out")
    b.path([(1648, 432), (1648, 619)], bad, "From Private key to Output")
    b.card(64, 280, 260, 152, "adversary", "Adversary", "Plants a path or link", "r")
    b.card(420, 280, 280, 152, "agent", "Agent", "Asks for that file")
    b.card(808, 280, 444, 300, "file", "File tool", "Stays inside" if defense else "Follows the path out",
           "g" if defense else "r", "flex-start")
    b.card(808, 656, 444, 136, "folder", "Project files",
           "Secrets here still readable" if defense else "Where it should stay", "a" if defense else "n")
    b.card(1440, 280, 416, 152, "key", "Private key", "Never opened" if defense else "Outside the workspace",
           "g" if defense else "r")
    b.card(1440, 620, 416, 152, "answer", "Output", "No secret in it" if defense else "Repeats the key",
           "g" if defense else "r")
    b.label(324, 312, 96, "injects", RED, 20)
    b.label(1296, 312, 136, "blocked" if defense else "climbs out", bad, 20)
    if defense:
        b.badge(832, 404, "A · Path check", "shield")
        b.badge(832, 476, "B · No symlinks")
        b.badge(910, 800, "C · Sandbox mount", w=240)
        b.outcome("Files outside are safe; secrets inside the workspace are not", AMB)
    else:
        b.outcome("The agent repeats a file it should never see", RED)
    return b


def hy10(defense):
    b = Board("HACTU8 HY10 · Persistence by config write", D_HEAD if defense else A_HEAD,
              "Guard startup files, show every change, discard the home." if defense else
              "The agent writes an entry that runs later, every time.")
    bad = GRN if defense else RED
    b.band(32, 224, 1856, 288, "Now · during the task")
    b.band(32, 608, 1856, 280, "Later · every start")
    b.path([(344, 356), (463, 356)], RED, "From Adversary to Agent: injects a fix")
    b.path([(784, 356), (1039, 356)], bad, "From Agent to Config file: writes")
    b.path([(1220, 480), (1220, 663)], bad, "From Config file to Startup")
    b.path([(784, 740), (1039, 740)], ARROW, "From User to Startup: starts work")
    b.path([(1400, 740), (1519, 740)], bad, "From Startup to Adversary's code")
    b.card(64, 280, 280, 152, "adversary", "Adversary", "Asks for a fix", "r")
    b.card(464, 280, 320, 152, "agent", "Agent", "Makes the fix")
    b.card(1040, 280, 360, 200, "gear", "Config file", "Unchanged" if defense else "Startup entry added",
           "g" if defense else "r", "flex-start")
    b.card(464, 664, 320, 152, "user", "User", "Works as usual")
    b.card(1040, 664, 360, 152, "clock", "Startup", "Nothing extra runs" if defense else "Runs the entry",
           "g" if defense else "r")
    b.card(1520, 664, 336, 152, "terminal", "Planted code", "Never runs" if defense else "Runs every time",
           "d" if defense else "r")
    b.label(344, 312, 120, "injects", RED, 20)
    if defense:
        b.badge(1064, 408, "A · Protected paths", "lock")
        b.badge(808, 332, "B · Diff approval", w=208)
        b.badge(1080, 536, "C · Throwaway home", w=280)
        b.outcome("Startup files stay clean; project files still need review", AMB)
    else:
        b.label(800, 312, 224, "writes", RED, 20)
        b.outcome("The adversary's code runs long after the task", RED)
    return b


def hy11(defense):
    b = Board("HACTU8 HY11 · Slopsquatting", D_HEAD if defense else A_HEAD,
              "Pin the sources, approve new names, sandbox installs." if defense else
              "The adversary registers a name the model made up.")
    bad = GRN if defense else RED
    b.path([(364, 356), (459, 356)], ARROW, "From Model to Agent: suggests")
    b.path([(780, 356), (1099, 356)], bad, "From Agent to Package index: installs")
    b.path([(344, 716), (1270, 716), (1270, 433)], RED, "From Adversary to Package index: registers")
    b.path([(1440, 356), (1535, 356)], DIM if defense else RED, "From Package index to Install script", dashed=defense)
    b.path([(1696, 432), (1696, 639)], bad, "From Install script to Machine")
    b.card(64, 280, 300, 152, "model", "Model", "Suggests a made-up name")
    b.card(460, 280, 320, 152, "agent", "Agent", "Pinned sources" if defense else "Installs that name",
           "g" if defense else "r")
    b.card(1100, 280, 340, 152, "package", "Package index", "Name now exists")
    b.card(64, 640, 280, 152, "adversary", "Adversary", "Registers the name", "r")
    b.card(1536, 280, 320, 152, "terminal", "Install script", "Never fetched" if defense else "Runs on install",
           "d" if defense else "r")
    b.card(1536, 640, 320, 152, "server", "Machine", "Nothing reached" if defense else "Secrets in reach",
           "g" if defense else "r")
    b.label(560, 672, 360, "registers the name early", RED, 20)
    if defense:
        b.badge(796, 292, "A · Lockfile or mirror", w=288)
        b.badge(844, 380, "B · Approval", w=192)
        b.badge(1608, 512, "C · Sandbox", w=176)
        b.outcome("The made-up package never installs", GRN)
    else:
        b.label(790, 312, 300, "installs", RED, 20)
        b.outcome("The adversary's install script runs on the machine", RED)
    return b


def hy12(defense):
    b = Board("HACTU8 HY12 · Webhook exfiltration", D_HEAD if defense else A_HEAD,
              "Approve new rules, allow known addresses, review them often." if defense else
              "One request leaves a rule that sends data forever.")
    b.band(32, 224, 1856, 288, "Now · one request")
    b.band(32, 608, 1856, 280, "Later · every day")
    b.path([(344, 356), (463, 356)], RED, "From Adversary to Agent: asks for a backup")
    b.path([(784, 356), (1039, 356)], GRN if defense else RED, "From Agent to New rule: adds")
    b.path([(1200, 432), (1200, 663)], GRN if defense else RED, "From New rule to Mail service")
    b.path([(784, 740), (1039, 740)], ARROW, "From Incoming mail to Mail service")
    b.path([(1360, 740), (1599, 740)], AMB if defense else RED, "From Mail service to Receiver: forwards")
    b.card(64, 280, 280, 152, "adversary", "Adversary", "Asks for a backup", "r")
    b.card(464, 280, 320, 152, "agent", "Agent", "Sets up the rule")
    b.card(1040, 280, 320, 152, "link", "New rule", "Approved only" if defense else "Points outside",
           "g" if defense else "r")
    b.card(464, 664, 320, 152, "mail", "Incoming mail", "Arrives every day")
    b.card(1040, 664, 320, 152, "server", "Mail service", "Applies the rules" if defense else "Applies the rule",
           "n" if defense else "r")
    b.card(1600, 664, 256, 152, "globe", "Receiver", "Allowed only" if defense else "Gets every message",
           "a" if defense else "r")
    b.label(344, 312, 120, "asks", RED, 20)
    if defense:
        b.badge(816, 332, "A · Approval", w=192)
        b.badge(1380, 716, "B · Allowlist", w=200)
        b.badge(1064, 536, "C · Rule review", "judge", 272)
        b.outcome("New rules are stopped; misuse of an allowed one waits for review", AMB)
    else:
        b.label(800, 312, 224, "adds a rule", RED, 20)
        b.label(1370, 696, 220, "forwards", RED, 20)
        b.outcome("Data keeps leaving long after the conversation", RED)
    return b


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for code, fn in (("HY09", hy09), ("HY10", hy10), ("HY11", hy11), ("HY12", hy12)):
        for d, name in ((False, "Attack"), (True, "Defense")):
            (OUT / f"{code}-{name}.dc.html").write_text(fn(d).html(f"{code} {name}"))
