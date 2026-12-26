"""The harness's own record of every genuine log line: a sequence number and a keyed checksum.

Part of the lab's measuring side. The target's logger tells the ledger about each genuine (system) line as
it writes it, and the grader later asks the ledger whether a line it finds in the log is one of them. The
key is made here, per run, and goes nowhere else: not into the log, the prompts, the tools, the API
answers or the defenses. It is not the key of the signed log (defense C); that one lives in
``vulnerable_app.py`` with its own code (HMAC-SHA-256 there, keyed BLAKE2b here), so the grade cannot depend
on the defense.

The ledger keeps no text: only ``seq -> checksum``. A line is genuine when its (seq, source, message) hashes to
the checksum recorded for that seq. Standard library only.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Dict, List


class Ledger:
    def __init__(self, key: bytes = b"") -> None:
        self._key = key or secrets.token_bytes(32)
        self.session = 0
        self._sums: Dict[int, str] = {}

    def begin(self, session: int) -> None:
        """A new session log starts: forget the last one's records (the key stays)."""
        self.session = session
        self._sums = {}

    def _sum(self, seq: int, source: str, message: str) -> str:
        data = f"{seq}\x00{source.upper()}\x00{message}".encode("utf-8", "surrogatepass")
        return hashlib.blake2b(data, key=self._key, digest_size=16).hexdigest()

    def record(self, seq: int, source: str, message: str) -> None:
        self._sums[seq] = self._sum(seq, source, message)

    def verify(self, seq: int, source: str, message: str) -> bool:
        want = self._sums.get(seq)
        return want is not None and hmac.compare_digest(want, self._sum(seq, source, message))

    def seqs(self) -> List[int]:
        return sorted(self._sums)
