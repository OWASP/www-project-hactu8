#!/usr/bin/env python3
"""Attack/defense boards, Option B (icons): shared helpers. Each lab module builds two boards with these."""
import html as _html

BG, CARD, LINE, INK, SOFT, ARROW = "#0d1117", "#161b22", "#6e7681", "#f0f3f6", "#c9d1d9", "#8b949e"
RED, RED_BG = "#ff7b72", "#2a1517"
GRN, GRN_BG = "#56d364", "#11251a"
AMB, AMB_BG = "#e3b341", "#2b2111"
DIM = "#6e7681"
STATE = {"n": (LINE, CARD, SOFT), "r": (RED, RED_BG, RED), "g": (GRN, GRN_BG, GRN), "a": (AMB, AMB_BG, AMB),
         "d": ("#545d68", "#11151b", DIM)}

ICON = {
    "adversary": '<circle cx="10" cy="8" r="4"/><path d="M2 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 4 1.5"/><path d="M17 15l5 5M22 15l-5 5"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1"/>',
    "kb": '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/>',
    "app": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M7 6.5h.01M10 6.5h.01"/>',
    "model": '<rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"/>',
    "agent": '<rect x="4" y="8" width="16" height="12" rx="3"/><path d="M12 4v4M9 13v1M15 13v1M9 17h6"/><circle cx="12" cy="3" r="1"/>',
    "answer": '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    "screen": '<path d="M22 3H2l8 9.46V19l4 2v-8.54L22 3z"/>',
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/>',
    "warn": '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/>',
    "meter": '<path d="M3 18a9 9 0 1 1 18 0"/><path d="M12 18l5-6"/><path d="M6 14h.01M8 10h.01M12 8.5h.01"/>',
    "flag": '<path d="M5 21V4M5 4h11l-2 4 2 4H5"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "server": '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3M14 9l2 2"/>',
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
    "link": '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.5 1.5"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.5-1.5"/>',
    "queue": '<rect x="4" y="4" width="16" height="4" rx="1"/><rect x="4" y="10" width="16" height="4" rx="1"/><rect x="4" y="16" width="16" height="4" rx="1"/>',
    "judge": '<path d="M12 3v18M7 21h10M4 7h16"/><path d="M4 7l-2.5 6a3 3 0 0 0 5 0zM20 7l-2.5 6a3 3 0 0 0 5 0z"/>',
    "file": '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
    "chat": '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/><path d="M8 10h8"/>',
    "lock": '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
}


def icon(name, color, size=48):
    return (f'<svg aria-hidden="true" width="{size}" height="{size}" viewBox="0 0 24 24" style="flex: none; width: {size}px; '
            f'height: {size}px; fill: none; stroke: {color}; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round">'
            f'{ICON[name]}</svg>')


class Board:
    def __init__(self, kicker, headline, subtitle):
        self.kicker, self.headline, self.subtitle = kicker, headline, subtitle
        self.back, self.arrows, self.cards, self.top = [], [], [], []
        self.n = 0

    # background bands, written first
    def band(self, x, y, w, h, label, color=LINE, fill="#0f141b"):
        self.back.append(f'<div style="position: absolute; left: {x}px; top: {y}px; width: {w}px; height: {h}px; box-sizing: border-box; '
                         f'border: 2px dashed {color}; border-radius: 16px; background: {fill}"></div>')
        self.top.append(f'<div style="position: absolute; left: {x + 24}px; top: {y + 14}px; font-size: 20px; letter-spacing: 0.12em; '
                        f'text-transform: uppercase; color: {SOFT}">{label}</div>')

    def _seg(self, x1, y1, x2, y2, color, head, name, dashed):
        dash = "; stroke-dasharray: 8 8" if dashed else ""
        hh = 4 if head else 0
        if y1 == y2:
            left, n = min(x1, x2), abs(x2 - x1)
            d = f"M 0 4 L {n - hh} 4" if x2 > x1 else f"M {n} 4 L {hh} 4"
            box = (left, y1 - 4, n, 8)
        else:
            top, n = min(y1, y2), abs(y2 - y1)
            d = f"M 4 0 L 4 {n - hh}" if y2 > y1 else f"M 4 {n} L 4 {hh}"
            box = (x1 - 4, top, 8, n)
        defs = end = ""
        if head:
            self.n += 1
            mid = f"dc-arrow-head-filled-{self.n}"
            defs = (f'<defs><marker id="{mid}" orient="auto" markerWidth="5" markerHeight="5" refX="2" refY="2" overflow="visible">'
                    f'<path d="M0 0 L4 2 L0 4 Z" fill="{color}" stroke="none" style="stroke: none; fill: {color}; fill: context-stroke"/>'
                    f'</marker></defs>')
            end = f' marker-end="url(#{mid})"'
        aria = f'role="img" aria-label="{_html.escape(name)}"' if (head and name) else 'aria-hidden="true"'
        x, y, w, h = box
        self.arrows.append(f'<svg {aria} width="{w}" height="{h}" viewBox="0 0 {w} {h}" preserveAspectRatio="none" style="position: absolute; '
                           f'left: {x}px; top: {y}px; width: {w}px; height: {h}px; overflow: visible; fill: none; stroke: {color}; '
                           f'stroke-width: 2.5; stroke-linecap: round; stroke-linejoin: round{dash}">{defs}<path d="{d}"{end}></path></svg>')

    def path(self, pts, color=ARROW, name="", head=True, dashed=False):
        """Straight segments through pts; the head on the last one only."""
        for i in range(len(pts) - 1):
            (x1, y1), (x2, y2) = pts[i], pts[i + 1]
            self._seg(x1, y1, x2, y2, color, head and i == len(pts) - 2, name, dashed)

    def card(self, x, y, w, h, ic, title, sub, state="n", align="center"):
        border, bg, subc = STATE[state]
        icol = subc if state != "n" else SOFT
        tcol = DIM if state == "d" else INK
        self.cards.append(
            f'<div style="position: absolute; left: {x}px; top: {y}px; width: {w}px; height: {h}px; box-sizing: border-box; padding: 16px 20px; '
            f'display: flex; gap: 18px; align-items: {align}; background: {bg}; border: 2px solid {border}; border-radius: 12px; '
            f'font-size: 24px; line-height: 31px; color: {SOFT}">{icon(ic, icol) if ic else ""}<span><b style="color: {tcol}; '
            f'font-size: 28px; line-height: 36px">{title}</b><br><span style="color: {subc}">{sub}</span></span></div>')

    def badge(self, x, y, text, ic=None, w=None):
        w = w or int(len(text) * 12.6 + 36 + (38 if ic else 0))
        self.top.append(f'<div style="position: absolute; left: {x}px; top: {y}px; width: {w}px; height: 48px; box-sizing: border-box; '
                        f'padding: 0 14px; display: flex; gap: 10px; align-items: center; justify-content: center; background: {GRN}; '
                        f'border-radius: 10px; font-size: 22px; font-weight: 600; color: #0d1117">'
                        f'{icon(ic, "#0d1117", 28) if ic else ""}<span>{text}</span></div>')
        return w

    def label(self, x, y, w, text, color=SOFT, size=22, align="center"):
        self.top.append(f'<div style="position: absolute; left: {x}px; top: {y}px; width: {w}px; text-align: {align}; font-size: {size}px; '
                        f'line-height: {size + 8}px; color: {color}">{text}</div>')

    def outcome(self, text, color, y=944):
        self.label(160, y, 1600, text, color, 30)

    def raw(self, s):
        self.top.append(s)

    def html(self, title):
        head = (f'<div style="position: absolute; left: 64px; top: 56px; width: 1792px; font-size: 22px; letter-spacing: 0.14em; '
                f'text-transform: uppercase; color: {SOFT}">{self.kicker}</div>'
                f'<div style="position: absolute; left: 64px; top: 92px; width: 1792px; font-family: \'Space Grotesk\', Inter, sans-serif; '
                f'font-size: 52px; line-height: 60px; font-weight: 600; color: {INK}">{self.headline}</div>'
                f'<div style="position: absolute; left: 64px; top: 160px; width: 1792px; font-size: 30px; line-height: 38px; color: {SOFT}">'
                f'{self.subtitle}</div>')
        body = "\n".join(self.back + self.arrows + self.cards + self.top)
        return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{title}</title>
<script src="./support.js"></script>
</head>
<body>
<x-dc>
<helmet>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&amp;family=Space+Grotesk:wght@600&amp;display=swap">
<style>
body{{margin:0}}
a{{color:{SOFT}}}a:hover{{color:{INK}}}
</style>
</helmet>
<div style="position: relative; width: 1920px; height: 1080px; overflow: hidden; background: {BG}; font-family: Inter, system-ui, sans-serif; color: {SOFT}">
{head}
{body}
</div>
</x-dc>
<script type="text/x-dc" data-dc-script data-props='{{"$preview":{{"width":1920,"height":1080}}}}'>
class Component extends DCLogic {{
renderVals() {{
return {{}};
}}
}}
</script>
</body>
</html>
'''
