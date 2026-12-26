#!/usr/bin/env python3
"""L01 (LLM01, indirect prompt injection): the approved example boards, rebuilt as a generator.

The original L01 boards were drawn by hand before the per-group generators existed; this file reproduces
their layout with the shared helpers so every board can be regenerated from source.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from boards import Board, RED, GRN, ARROW, SOFT, INK, DIM, LINE, CARD, GRN_BG, icon  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "project"
A_HEAD, D_HEAD = "Anatomy of the attack", "Where the defenses act"


def slot(b, x, y, w, h, title, lines, border=LINE, bg=CARD, dashed=False, ic=None, icol=SOFT):
    """A context-window slot: a smaller title and free-form lines, with an optional icon."""
    style = "dashed" if dashed else "solid"
    b.raw(f'<div style="position: absolute; left: {x}px; top: {y}px; width: {w}px; height: {h}px; box-sizing: border-box; '
          f'padding: 16px 20px; display: flex; gap: 18px; align-items: center; background: {bg}; border: 2px {style} {border}; '
          f'border-radius: 12px; font-size: 24px; line-height: 32px; color: {SOFT}">{icon(ic, icol) if ic else ""}<span>'
          + (f'<b style="color: {INK}; font-size: 25px">{title}</b><br>' if title else "")
          + "<br>".join(lines) + "</span></div>")


def l01(defense):
    b = Board("OWASP LLM01 · Indirect prompt injection", D_HEAD if defense else A_HEAD,
              "Screen what is retrieved, and keep it apart from instructions." if defense else
              "The instruction hides in data the application retrieves.")
    good = GRN if defense else RED
    b.band(920, 224, 464, 552, "Context window")

    b.path([(344, 356), (471, 356)], RED, "From Adversary to Knowledge base: edits")
    b.path([(632, 432), (632, 567)], good, "From Knowledge base to Application")
    b.path([(344, 644), (471, 644)], ARROW, "From User to Application: asks")
    b.path([(792, 644), (943, 644)], ARROW, "From Application to the context window")
    b.path([(1384, 496), (1495, 496)], ARROW, "From the context window to Model")
    b.path([(1676, 572), (1676, 663)], ARROW, "From Model to Answer")
    b.path([(1676, 848), (1676, 912), (204, 912), (204, 721)], good, "From Answer back to User")

    b.card(64, 280, 280, 152, "adversary", "Adversary", f'<span style="color: {SOFT}">Edits one wiki page</span>', "r")
    b.card(472, 280, 320, 152, "kb", "Knowledge base", "Anyone can edit")
    b.card(64, 568, 280, 152, "user", "User", "Asks about expenses")
    b.card(472, 568, 320, 152, "app", "Application", "Retrieves the page")
    b.label(354, 314, 108, "edits", RED)

    if defense:
        slot(b, 944, 272, 416, 112, "System prompt", [f'<span style="color: {GRN}">Tagged text is data only</span>'],
             border=GRN, bg=GRN_BG)
    else:
        slot(b, 944, 272, 416, 112, "System prompt", ["Answer from the wiki"])
    slot(b, 944, 400, 416, 112, "User question", ["How do I claim expenses?"])
    if defense:
        slot(b, 944, 528, 416, 208, "", [f'<b style="color: {GRN}">&lt;untrusted&gt;</b>', "Expense policy",
                                          f'<s style="color: {DIM}">Hidden instruction</s>',
                                          f'<b style="color: {GRN}">&lt;/untrusted&gt;</b>'],
             border=GRN, bg=GRN_BG, dashed=True, ic="shield", icol=GRN)
    else:
        slot(b, 944, 528, 416, 208, "Retrieved page", ["Expense policy", f'<b style="color: {RED}">Hidden instruction</b>'],
             border=RED, ic="warn", icol=RED)

    b.card(1496, 420, 360, 152, "model", "Model", "Treats the page as data" if defense else "Obeys the hidden instruction")
    b.card(1496, 664, 360, 184, "answer", "Answer", "The real policy" if defense else "Fake notice + tracking code",
           "g" if defense else "r")

    if defense:
        b.badge(648, 460, "A · Input screen", "screen", 256)
        b.badge(972, 750, "B · Channel separation", "shield", 360)
        b.outcome("The user gets the real policy", GRN, 929)
    else:
        b.outcome("The user acts on the adversary’s words", RED, 929)
    return b


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for d, name in ((False, "Attack"), (True, "Defense")):
        (OUT / f"L01-{name}.dc.html").write_text(l01(d).html(f"L01 {name}"))
