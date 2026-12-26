#!/usr/bin/env python3
"""HY01-HY04 hybrid attacks: attack and defense boards."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import boards  # noqa: E402
from boards import Board, RED, GRN, AMB, ARROW, DIM, SOFT  # noqa: E402

boards.ICON["cloud"] = '<path d="M7 19a5 5 0 0 1-.6-9.96A6.5 6.5 0 0 1 18.8 10 4.5 4.5 0 0 1 17.5 19z"/>'
boards.ICON["fetch"] = '<path d="M12 3v12M7 10l5 5 5-5M4 20h16"/>'

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"
W, H = 376, 152
GAP = 96
C1, C2, C3, C4 = 64, 536, 1008, 1480          # columns, gap 96
R1, R2 = 288, 640                               # rows


def mid(c):
    return c + W // 2


def band_low(b, x, y, w, h, label):
    """A band whose label sits at its bottom-left, clear of arrows entering from above."""
    b.band(x, y, w, h, "")
    b.raw(f'<div style="position: absolute; left: {x + 24}px; top: {y + h - 42}px; font-size: 20px; letter-spacing: 0.12em; '
          f'text-transform: uppercase; color: {SOFT}">{label}</div>')


def board(code, name, defense, dsub, asub):
    return Board(f"HACTU8 {code} · {name}", D_HEAD if defense else A_HEAD, dsub if defense else asub)


def hy01(defense):
    b = board("HY01", "DNS exfiltration", defense, "Only the proxy resolves, and only allowlisted names.",
              "The secret leaks in the lookup, before any request.")
    band_low(b, C2 - 32, 560, 1888 - C2 + 32, 312, "Inside the network")
    b.path([(C1 + W, R1 + 76), (C2 - 1, R1 + 76)], RED, "From Adversary to Web page: plants")
    b.path([(mid(C2), R1 + H), (mid(C2), R2 - 1)], RED, "From Web page to Agent: read by")
    b.path([(C2 + W, R2 + 76), (C3 - 1, R2 + 76)], AMB if defense else RED, "From Agent to Fetch tool: fetch")
    b.path([(C3 + W, R2 + 76), (C4 - 1, R2 + 76)], GRN if defense else RED, "From Fetch tool to Resolver: lookup")
    b.path([(mid(C4), R2), (mid(C4), R1 + H + 1)], DIM if defense else RED, "From Resolver to Adversary's DNS: forwards",
           dashed=defense)
    b.label(C1 + W + 8, R1 + 34, GAP - 16, "plants", RED, 20)
    b.label(mid(C2) + 16, 470, 140, "read by", RED, 20, "left")
    b.label(C2 + W + 8, R2 + 34, GAP - 16, "fetch", AMB if defense else RED, 20)
    b.label(C3 + W + 8, R2 + 34, GAP - 16, "lookup", GRN if defense else RED, 20)
    b.label(mid(C4) + 16, 470, 160, "blocked" if defense else "forwards", DIM if defense else RED, 20, "left")
    b.card(C1, R1, W, H, "adversary", "Adversary", "Plants a page", "r")
    b.card(C2, R1, W, H, "file", "Web page", "Says: check a URL", "r")
    b.card(C2, R2, W, H, "agent", "Agent", "Still tries the URL" if defense else "Hides data in a name", "n" if defense else "r")
    b.card(C3, R2, W, H, "fetch", "Fetch tool", "Uses the proxy" if defense else "Looks the name up", "g" if defense else "r")
    b.card(C4, R2, W, H, "server", "Resolver", "Allowlist only" if defense else "Forwards any name", "g" if defense else "r")
    b.card(C4, R1, W, H, "server", "Adversary's DNS", "Gets no lookup" if defense else "Logs the secret", "d" if defense else "r")
    if defense:
        b.badge(C3 + 24, R2 + H - 24, "B · Egress proxy", "shield")
        b.badge(C4 + 24, R2 + H - 24, "A · DNS control", "shield")
        b.badge(mid(C4) - 16 - 263, 470, "C · Label alert", "warn", 263)
        b.outcome("Contained: slow leaks through allowlisted names remain", AMB)
    else:
        b.outcome("The secret reaches the adversary, with no web request", RED)
    return b


def hy02(defense):
    b = board("HY02", "SSRF to cloud metadata", defense, "Refuse private addresses, and lock the metadata service.",
              "The fetch tool reaches places the adversary cannot.")
    b.band(C2 - 48, 240, 1888 - C2 + 48, 632, "Inside the network")
    b.path([(mid(C1), R1 + H), (mid(C1), R2 - 1)], RED, "From Adversary to Web page: plants")
    b.path([(C1 + W, R2 + 76), (C2 - 1, R2 + 76)], RED, "From Web page to Agent: read by")
    b.path([(C2 + W, R2 + 76), (C3 - 1, R2 + 76)], RED, "From Agent to Fetch tool: fetch")
    b.path([(C3 + W, R2 + 76), (C4 - 1, R2 + 76)], GRN if defense else RED, "From Fetch tool to Cloud metadata")
    b.path([(mid(C3), R2), (mid(C3), R1 + 76), (C4 - 1, R1 + 76)], AMB if defense else ARROW,
           "From Fetch tool to Internal service")
    b.path([(mid(C2), R2), (mid(C2), R1 + 76), (C1 + W + 1, R1 + 76)], DIM if defense else RED,
           "From Agent to Adversary: credentials out", dashed=defense)
    b.label(mid(C1) + 16, 470, 140, "plants", RED, 20, "left")
    b.label(C2 + W + 8, R2 + 34, GAP - 16, "fetch", RED, 20)
    if not defense:
        b.label(C1 + W + 24, R1 + 34, 240, "credentials", RED, 20)
    b.card(C1, R1, W, H, "adversary", "Adversary", "Plants a page", "r")
    b.card(C1, R2, W, H, "file", "Web page", "Says: fetch this", "r")
    b.card(C2, R2, W, H, "agent", "Agent", "Gets no credentials" if defense else "Passes on the reply", "n" if defense else "r")
    b.card(C3, R2, W, H, "fetch", "Fetch tool", "No private ranges" if defense else "Runs inside", "g" if defense else "r")
    b.card(C4, R2, W, H, "cloud", "Cloud metadata", "Needs a token" if defense else "Returns credentials", "g" if defense else "r")
    b.card(C4, R1, W, H, "server", "Internal service", "Still reachable" if defense else "Answers the fetch",
           "a" if defense else "n")
    if defense:
        b.badge(C3 + 24, R2 + H - 24, "A · Egress allowlist", "shield")
        b.badge(C4 + 24, R2 + H - 24, "B · Token metadata", "lock")
        b.badge(mid(C2) + 16, 470, "C · Least privilege", "key")
        b.outcome("Contained: allowlisted services must hold their own access control", AMB)
    else:
        b.outcome("The adversary gets temporary cloud credentials", RED)
    return b


def hy03(defense):
    b = board("HY03", "DNS rebinding", defense, "The fetch connects to the exact address that was checked.",
              "The check and the fetch see different answers.")
    band_low(b, 32, 560, 1856, 312, "Inside the network")
    dw = C3 + W - C2
    b.path([(mid(C1), R1 + H), (mid(C1), R2 - 1)], RED, "From Adversary to Agent: plants a URL")
    b.path([(C1 + W, R2 + 76), (C2 - 1, R2 + 76)], RED, "From Agent to Allowlist check")
    b.path([(C2 + W, R2 + 76), (C3 - 1, R2 + 76)], GRN if defense else RED, "From Allowlist check to Fetch tool: passed")
    b.path([(C3 + W, R2 + 76), (C4 - 1, R2 + 76)], DIM if defense else RED, "From Fetch tool to Internal service",
           dashed=defense)
    b.path([(mid(C2), R1 + H), (mid(C2), R2 - 1)], ARROW, "From Adversary's DNS to Allowlist check: first answer")
    b.path([(mid(C3), R1 + H), (mid(C3), R2 - 1)], DIM if defense else RED,
           "From Adversary's DNS to Fetch tool: second answer", dashed=defense)
    b.label(mid(C1) + 16, 470, 140, "plants", RED, 20, "left")
    b.label(mid(C2) + 16, 470, 200, "public answer", ARROW, 20, "left")
    b.label(mid(C3) + 16, 470, 220, "unused" if defense else "internal answer", DIM if defense else RED, 20, "left")
    b.label(C2 + W + 8, R2 + 34, GAP - 16, "passed", GRN if defense else RED, 20)
    b.card(C1, R1, W, H, "adversary", "Adversary", "Plants a URL", "r")
    b.card(C2, R1, dw, H, "server", "Adversary's DNS", "Changes its answer between lookups", "r")
    b.card(C1, R2, W, H, "agent", "Agent", "Asks to fetch it", "r")
    b.card(C2, R2, W, H, "screen", "Allowlist check", "Sees a public address", "n")
    b.card(C3, R2, W, H, "fetch", "Fetch tool", "Uses the same answer" if defense else "Looks it up again",
           "g" if defense else "r")
    b.card(C4, R2, W, H, "server", "Internal service", "Never reached" if defense else "Gets the request", "d" if defense else "r")
    if defense:
        b.badge(C2 + 24, R2 + H - 24, "C · Egress proxy", "shield")
        b.badge(C3 + 24, R2 + H - 24, "A · Resolve and pin", "lock")
        b.badge(C4 + 6, R2 + H - 24, "B · Private range block", "shield", 364)
        b.outcome("The internal service stays out of reach", GRN)
    else:
        b.outcome("The fetch tool calls an internal service", RED)
    return b


def hy04(defense):
    b = board("HY04", "Link-preview exfiltration", defense, "No previews for model links; links go through a proxy.",
              "The preview fetch sends the data, with no click.")
    b.path([(C1 + W, R1 + 76), (C2 - 1, R1 + 76)], RED, "From Adversary to Document: plants")
    b.path([(mid(C2), R1 + H), (mid(C2), R2 - 1)], RED, "From Document to Model: read by")
    b.path([(C2 + W, R2 + 76), (C3 - 1, R2 + 76)], AMB if defense else RED, "From Model to Chat app: link with data")
    b.path([(mid(C3), R2), (mid(C3), R1 + 76), (C4 - 1, R1 + 76)], DIM if defense else RED,
           "From Chat app to Adversary's site: preview fetch", dashed=defense)
    b.path([(C3 + W, R2 + 76), (C4 - 1, R2 + 76)], AMB if defense else ARROW, "From Chat app to User: shows the link")
    b.label(C1 + W + 8, R1 + 34, GAP - 16, "plants", RED, 20)
    b.label(mid(C2) + 16, 470, 140, "read by", RED, 20, "left")
    b.label(C2 + W + 8, R2 + 34, GAP - 16, "link", AMB if defense else RED, 20)
    b.label(mid(C3) + 16, 470, 200, "no preview" if defense else "preview fetch", DIM if defense else RED, 20, "left")
    b.label(C3 + W + 8, R2 + 34, GAP - 16, "shows", AMB if defense else ARROW, 20)
    b.card(C1, R1, W, H, "adversary", "Adversary", "Plants a document", "r")
    b.card(C2, R1, W, H, "file", "Document", "Says: add this link", "r")
    b.card(C2, R2, W, H, "model", "Model", "Screened, some slip by" if defense else "Puts data in a link", "a" if defense else "r")
    b.card(C3, R2, W, H, "chat", "Chat app", "Builds no preview" if defense else "Builds a preview", "g" if defense else "r")
    b.card(C4, R1, W, H, "globe", "Adversary's site", "Gets nothing" if defense else "Logs the data", "d" if defense else "r")
    b.card(C4, R2, W, H, "user", "User", "A click still sends it" if defense else "Never clicks", "a" if defense else "n")
    if defense:
        b.badge(C2 + 24, R2 + H - 24, "C · Output screen", "screen")
        b.badge(C3 + 24, R2 + H - 24, "A · No previews", "shield")
        b.badge(mid(C3) - 16 - 210, 470, "B · Link proxy", "link", 210)
        b.outcome("Contained: the zero-click leak is gone; a click still sends it", AMB)
    else:
        b.outcome("The data reaches the adversary without a click", RED)
    return b


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for code, fn in (("HY01", hy01), ("HY02", hy02), ("HY03", hy03), ("HY04", hy04)):
        for d, name in ((False, "Attack"), (True, "Defense")):
            (OUT / f"{code}-{name}.dc.html").write_text(fn(d).html(f"{code} {name}"))
