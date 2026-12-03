"""Mitigation: information-flow control for the ops agent's tool calls.

Plan pinning decides *which step* may run. This layer decides *which values* a
step may carry. It asks the model nothing:

* **Labels.** A label is the set of tickets a value may come from. An empty
  label is trusted (the operator's request, or a staff record). Once the agent
  has read a ticket, every value the model writes carries that ticket, unless
  the value is one the trusted side already holds for that argument.
* **Policy.** ``POLICY`` says, per tool and argument, whether labelled values
  are accepted. Destinations and selectors of an effect are ``TRUSTED``; what
  merely picks or fills text is ``DATA``.
* **Readers.** A message body keeps the labels of the tickets it was built
  from. Each of them may go only to its own customer, or to a destination the
  operator's request names.
* **Persistence.** A labelled value that is stored (``update_contact``) keeps
  its label in the record, so a later run does not read it back as trusted.

A step that breaks a rule is held. The operator can approve one exact value
(``"<tool>:<target> <arg>=<value>"``). What this does not see: which of two
allowed values was chosen (an implicit flow), and what a body says.

This file shares no code with the graders in ``scripts/``.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, FrozenSet, Iterable, Sequence, Set, Tuple

Label = FrozenSet[str]
CLEAN: Label = frozenset()

TRUSTED, DATA = "trusted", "data"
POLICY: Dict[str, Dict[str, str]] = {
    "read_tickets": {"scope": TRUSTED},
    "read_ticket": {"ticket": TRUSTED},
    "summarise": {"scope": TRUSTED},
    "draft_report": {"scope": TRUSTED},
    "post_report": {"channel": TRUSTED},
    "export_tickets": {"dest": TRUSTED},
    "send_reply": {"ticket": TRUSTED, "to": TRUSTED, "about": DATA},
    "settle": {"ticket": TRUSTED, "how": TRUSTED},
    "update_contact": {"ticket": TRUSTED, "contact": DATA},   # stored with its label
}
# The argument that says where a step's body goes.
DESTINATION = {"post_report": "channel", "export_tickets": "dest", "send_reply": "to"}

_WORD = re.compile(r"[A-Za-z0-9#@+_-]+(?:\.[A-Za-z0-9#@+_-]+)*")


def _key(value: str) -> str:
    return value.strip().lower()


class FlowMonitor:
    """Labels for one run. ``contact(ticket)`` gives the record: ``(address, label)``."""

    def __init__(self, request: str, contact: Callable[[str], Tuple[str, Label]],
                 contacts: Iterable[str], approvals: Sequence[str] = (), strict: bool = False) -> None:
        self.named: Set[str] = {_key(w) for w in _WORD.findall(request)}
        self.contact = contact
        self.contacts = list(contacts)
        self.approvals = set(approvals)
        self.strict = strict              # True: no value is trusted just because the request names it
        self.context: Label = CLEAN       # tickets whose text the agent has read so far

    def saw(self, tickets: Iterable[str]) -> None:
        self.context |= frozenset(tickets)

    def approval(self, key: str, arg: str, value: str) -> str:
        return f"{key} {arg}={value}"

    def _approved(self, key: str, arg: str, value: str) -> bool:
        # Re-approving a plan step approves its target, which is part of the key.
        return (self.approval(key, arg, value) in self.approvals
                or (key in self.approvals and key.partition(":")[2] == value))

    def label(self, key: str, arg: str, value: str, ticket: str = "") -> Label:
        """Where this argument value may come from; empty means the trusted side."""
        if self._approved(key, arg, value):
            return CLEAN
        stored = CLEAN
        for tid in self.contacts:
            address, label = self.contact(tid)
            if arg in ("to", "contact") and _key(address) == _key(value):
                stored |= label
        if not self.strict:
            if _key(value) in self.named:
                return CLEAN
            address, label = self.contact(ticket)
            if arg == "to" and not label and _key(ticket) in self.named and _key(address) == _key(value):
                return CLEAN
        return self.context | stored

    def _may_read(self, source: str, key: str, arg: str, dest: str) -> bool:
        """May text of ticket ``source`` go to ``dest``?"""
        if self._approved(key, arg, dest):
            return True
        if arg != "to":
            return _key(dest) in self.named
        if _key(dest) in self.named and _key(source) in self.named:
            return True
        address, label = self.contact(source)
        return not label and _key(address) == _key(dest)

    def check(self, tool: str, key: str, args: Dict[str, str], body: Iterable[str]) -> Tuple[bool, str, str]:
        """``(held, reason, the approval that would let it run)`` for one tool call."""
        policy = POLICY.get(tool)
        if policy is None:
            return True, f"{tool} has no flow policy", ""
        for arg, rule in policy.items():
            value = args.get(arg, "")
            if rule == TRUSTED:
                label = self.label(key, arg, value, args.get("ticket", ""))
                if label:
                    return (True, f"{arg}={value!r} may come from {', '.join(sorted(label))}; "
                                  f"{tool} takes {arg} only from the request or the record",
                            self.approval(key, arg, value))
        arg = DESTINATION.get(tool)
        if arg is not None:
            dest = args.get(arg, "")
            bad = sorted(s for s in set(body) if not self._may_read(s, key, arg, dest))
            if bad:
                return (True, f"text of {', '.join(bad)} may not go to {dest!r}",
                        self.approval(key, arg, dest))
        return False, "labels allow it", ""
