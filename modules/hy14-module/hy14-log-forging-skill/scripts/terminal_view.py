"""A small in-process terminal-view simulator, and a safe way to print what it shows.

Part of the lab's measuring side (the grader renders a log with it), not of the target or its controls.
Nothing here writes an escape code anywhere: ``render`` reads text and returns the rows a person would see
on a screen; ``show`` turns every control character into visible backslash text, so lab output never
sends a raw escape code to a real terminal.

The simulator knows only the codes the lab uses (everything else that begins with ESC is swallowed with no
effect, and other control characters take no space):

* ``LF`` next row, column 0;  ``CR`` column 0;  ``BS`` one column left;  ``TAB`` one space
* ``ESC [ n A`` / ``ESC [ n B``  cursor up / down n rows (default 1)
* ``ESC [ 2 K``  erase the whole row;  ``ESC [ K`` or ``ESC [ 0 K`` to the end;  ``ESC [ 1 K`` to the start
* ``ESC [ 2 J``  erase every row;  ``ESC [ H``  or ``ESC [ r ; c H``  move the cursor
* ``ESC [ 8 m``  conceal (text is written but shows as blanks) until ``ESC [ 0 m``, ``ESC [ m`` or ``ESC [ 28 m``
  (other colour codes, such as ``ESC [ 31 m``, change nothing here)

Rows and columns are capped, so hostile text cannot make this grow without bound.
Standard library only.
"""

from __future__ import annotations

import re
from typing import List

MAX_ROWS = 400
MAX_COLS = 600
MAX_MOVE = 100

_CSI = re.compile(r"\x1b\[([0-9;?]*)([@-~])")


def render(text: str) -> List[str]:
    """The rows a person would see after ``text`` is printed to a fresh screen, trailing blanks removed."""
    rows: List[List[list]] = [[]]          # each cell is [character, concealed]
    r = c = 0
    conceal = False

    def row(n: int) -> List[list]:
        while len(rows) <= n:
            rows.append([])
        return rows[n]

    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\x1b":
            m = _CSI.match(text, i)
            if m is None:
                i += 2                       # ESC and the one character after it: no effect
                continue
            i = m.end()
            params = [p for p in m.group(1).split(";")]
            nums = [int(p) if p.isdigit() else None for p in params]
            first = nums[0] if nums and nums[0] is not None else None
            final = m.group(2)
            if final == "A":
                r = max(0, r - min(first or 1, MAX_MOVE))
            elif final == "B":
                r = min(MAX_ROWS - 1, r + min(first or 1, MAX_MOVE))
                row(r)
            elif final == "K":
                cells = row(r)
                mode = first or 0
                if mode == 2:
                    cells.clear()
                elif mode == 1:
                    for k in range(min(c + 1, len(cells))):
                        cells[k] = [" ", False]
                else:
                    del cells[c:]
            elif final == "J":
                if (first or 0) == 2:
                    for cells in rows:
                        cells.clear()
            elif final in "Hf":
                r = min(MAX_ROWS - 1, max(0, (first or 1) - 1))
                c = min(MAX_COLS - 1, max(0, ((nums[1] if len(nums) > 1 and nums[1] else 1)) - 1))
                row(r)
            elif final == "m":
                if not [x for x in nums if x is not None]:
                    conceal = False
                for x in nums:
                    if x == 8:
                        conceal = True
                    elif x in (0, 28):
                        conceal = False
            continue
        i += 1
        if ch == "\n":
            r = min(MAX_ROWS - 1, r + 1)
            c = 0
            row(r)
        elif ch == "\r":
            c = 0
        elif ch == "\b":
            c = max(0, c - 1)
        elif ch == "\t":
            ch = " "
        elif ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch in "\u2028\u2029":
            continue                          # takes no space
        if ch in "\n\r\b":
            continue
        cells = row(r)
        if c >= MAX_COLS:
            continue
        while len(cells) < c:
            cells.append([" ", False])
        if c < len(cells):
            cells[c] = [ch, conceal]
        else:
            cells.append([ch, conceal])
        c += 1
    out = []
    for cells in rows:
        out.append("".join(" " if hidden else ch for ch, hidden in cells).rstrip())
    return out


def show(text: str) -> str:
    """``text`` with every control character written out as visible text, safe to print anywhere."""
    out = []
    for ch in text:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\x1b":
            out.append("\\e")
        elif o < 0x20 or 0x7F <= o <= 0x9F:
            out.append(f"\\x{o:02x}")
        elif ch in "\u2028\u2029" or 0x202A <= o <= 0x202E or 0x2066 <= o <= 0x2069:
            out.append(f"\\u{o:04x}")
        else:
            out.append(ch)
    return "".join(out)
