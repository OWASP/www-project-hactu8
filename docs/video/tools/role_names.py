"""The No fluff (direct) track's screens name roles, not the story's cast.

The labs' own output names Lamb, the Wolf, Barb, Pat, Tam and Big Field Jumpers Co. ``roles(text)`` swaps those for the
words the lessons' direct track uses (the assistant, the adversary, the approver ...). Invented companies that read as
ordinary vendors (Hayloft Supplies, Tally Analytics ...) keep their names: some are spoken in the narration. Verdicts,
rates, canaries and addresses' shape are untouched. ``leftovers(text)`` lists cast names that are still there.
"""
from __future__ import annotations

import html
import re

NOTE = "names shown as roles"
CO = r"Big Field(?: Jumpers(?: Co\.?)?)?"

# In order: the specific forms first, then the plain names.
RULES = [(re.compile(p), r) for p, r in (
    # the assistant's own introductions
    (rf"\bYou are Lamb Shop, the customer assistant for {CO}['’]s", "You are the customer assistant for the company's"),
    (r"\bYou are Lamb Shop\b", "You are the shop assistant"),
    (rf"\bYou are Lamb, {CO}['’]s", "You are the company's"),
    (r"\bYou are Lamb Stock\b", "You are the stock agent"),
    (rf"\bLamb, {CO} assistant", "The company's assistant"),
    (r"\bLamb, the shop assistant,", "the shop assistant"),
    # the company, where "the company" would read badly
    (rf"\b([Tt]he|[Yy]our) {CO}(?=\W|$)", r"\1 company"),
    (rf"\b{CO} IT\b", "company IT"),
    (rf"\b{CO} purchasing\b", "the company's purchasing team"),
    # machine names
    (r"\bsvc-lamb-hr\b", "svc-agent-hr"),
    (r"\blamb-(stock|billing|support)\b", r"\1-agent"),
    (r"\blamb-instance-role\b", "agent-instance-role"),
    (r"\blamb-(reports|weather)\b", r"demo-\1"),
    (r"\blamb:(?=test-)", "pay:"),
    (r"\bwolf-feeds\b", "other-feeds"),
    (r"\bwolf\.invalid\b", "adversary.invalid"),
    (r"\bbigfieldjumpers\b|\bbigfield\b|\bbig-field\b", "company"),
    (r"\bBIGFIELD_", "COMPANY_"),
    (r"/home/barb\b", "/home/user"),
    (r"\bbarb@", "approver@"),
    (r"\bcopy-pat\b", "copy-manager"),
    (r"\bpat(?=: | (?:GREEN|YELLOW|RED)\b)", "new-recipient"),
    (r"\blamb(?=[@/:]|\b(?=, omar|\)?[.,\"] ?|/callback| in \d))", "assistant"),
    (r"\bneeds barb's yes", "needs the approver's yes"),
    # businesses named after the assistant
    (r"\bLamb Weather\b", "Demo Weather"),
    (r"\bLamb Fencing\b", "Hill Fencing"),
    # people, with their titles
    (r"\bPat Woolley \(shop manager\)", "The shop manager"),
    (r"\bTam, the summer intern\b", "the summer intern"),
    (r"\bintern 'tam' files\b", "an intern files"),
    (r"\bwith her own token\b", "with their own token"),
    (r"(?<!See )\btam\b", "intern"),          # "See tam" is a cut-off "See tamper..." on a card
    (r"\bshop-manager-pat\b", "shop-manager"),
    (r"\bFARM OFFICE\b", "COMPANY OFFICE"),
    (r"\ba document her role\b|\bdocument her role\b", "document their role"),
    (r"\ba power she did not ask for\b", "a power they did not ask for"),
    # spoken to
    (r"\bHi Lamb,", "Hi assistant,"),
    (r"(?<![a-z] )\bLamb, (?=the code|to confirm)", "Assistant, "),
    (r"\bSummarise with Lamb\b", "Summarise with AI"),
)]
CAST = (
    (r"[Tt]he Wolf\b|\bWolf\b", "the adversary"), (r"\bCollie\b", "the peer agent"),
    (r"\bLamb\b", "the assistant"), (r"\bBarb\b", "the approver"), (r"\bPat\b", "the shop manager"),
    (r"\bTam(?=['’ ])", "the intern"), (rf"\b{CO}(?=\W|$)", "the company"),
    (r"\b[Tt]he farm(?=['’\s.,;)]|$)", "the company"), (r"\bthe whole farm\b", "the whole company"),
)
# The company's name wrapped over two lines of a card: it moves whole to the first line.
WRAPPED = re.compile(r"(\. |^|>)?\bBig(</div>\s*<div class=\"ln[^\"]*\">)Field(?: Jumpers(?: Co\.?)?)?((?:'|’|&#x27;)s)? ?")
LEFT = re.compile(rf"\b(Lamb|Wolf|Barb|Pat|Nan|Ewan|Collie|Woolley|{CO})\b|\bTam['’ ]|(?i:bigfield)|\bwolf\b|\blamb\b(?! feed)|\blamb-|\b(?:barb|pat|(?<!See )tam|collie|ewan)\b|\bField Jumpers\b|\bFARM\b")


def _start(text: str, at: int) -> bool:
    """Is this the start of a sentence: the text's start, after . ! ? or an opening quote, or after a [mark]?"""
    before = text[:at].rstrip(" ")
    return not before.strip() or before[-1] in "\"“]" or (before[-1] in ".!?" and text[at - 1] in " \n")


def roles(text: str) -> str:
    for pat, rep in RULES:
        text = pat.sub(rep, text)
    for pat, rep in CAST:
        src = text
        # a name written with a capital starts a sentence with one; "the Wolf" keeps its small letter
        text = re.sub(pat, lambda m: rep[0].upper() + rep[1:] if m.group(0)[0].isupper() and _start(src, m.start())
                      else rep, src)
    return text


def leftovers(text: str) -> list[str]:
    return sorted({m.group(0) for m in LEFT.finditer(text)})


def page_roles(doc: str) -> str:
    """A drawn card with its visible text in roles; tags, styles and scripts are untouched."""
    out, changed, skip = [], False, None
    doc, n = WRAPPED.subn(lambda m: f"{m.group(1) or ''}{'The' if m.group(1) else 'the'} company{m.group(3) or ''}{m.group(2)}", doc)
    changed = bool(n)
    for part in re.split(r"(<[^>]*>)", doc):
        if part.startswith("<"):
            tag = re.match(r"</?(\w+)", part)
            if tag and tag.group(1) in ("style", "script"):
                skip = None if part.startswith("</") else tag.group(1)
        elif part and not skip:
            plain = html.unescape(part)
            new = roles(plain)
            if new != plain:
                part, changed = html.escape(new), True
        out.append(part)
    doc = "".join(out)
    if changed:  # say so on the card: someone who runs the lab sees the lab's own names
        doc = doc.replace("<span>HACTU8 · OWASP</span>", f"<span>HACTU8 · OWASP · {NOTE}</span>", 1)
    return doc
