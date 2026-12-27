"""What the source text says about a gitleaks hit: a COBOL name, or a made-up value.

gitleaks redacts what it found, so the text at the position it gives is read again. Only a yes or
no leaves this module, never the text.
"""

from __future__ import annotations

import re
from itertools import pairwise
from pathlib import Path
from typing import Any

from assayly.packs.app._tools import positive_int, relative_path

COBOL_SUFFIXES = (".cbl", ".cob", ".cobol", ".cpy", ".pco")
# Token formats in which the issuer picks every character, so an alphabet is no accident. Values
# people choose themselves (passwords) are left out: a weak one may well be in use.
_ISSUED = frozenset(
    {
        "anthropic-api-key",
        "aws-access-token",
        "gcp-api-key",
        "github-app-token",
        "github-fine-grained-pat",
        "github-oauth",
        "github-pat",
        "github-refresh-token",
        "gitlab-pat",
        "npm-access-token",
        "openai-api-key",
        "sendgrid-api-token",
        "slack-app-token",
        "slack-bot-token",
        "slack-user-token",
        "stripe-access-token",
    }
)
_RUN = 8  # characters in a row, as in ABCDEFGH or 12345678
_MAX_FILE_BYTES = 10_000_000
_MAX_LINE_BYTES = 100_000  # gitleaks may count columns from a chunk on a longer line
_COBOL_WORD = re.compile(rb"(?:^|[\s(=])(?=[\w-]*[A-Za-z])[A-Za-z0-9][\w-]{0,30}\Z")


class SecretValues:
    def __init__(self, target: Path) -> None:
        self._target = target
        self._lines: dict[str, list[bytes]] = {}

    def is_cobol_name(self, leak: dict[str, Any]) -> bool:
        """Whether the value is a word of COBOL: a data name, since text there is in quotes.

        The generic rule's value holds no blank and ends its match, so the last word of the match
        is the whole value, on however many lines the match began.
        """
        rel = relative_path(self._target, str(leak.get("File") or ""))
        if rel is None or not rel.lower().endswith(COBOL_SUFFIXES):
            return False
        line = self._line(rel, leak.get("EndLine"))
        end = positive_int(leak.get("EndColumn"))
        if line is None or end is None:
            return False
        # gitleaks columns are one more than the real one on every line but the first.
        return all(_ends_with_name(line[:stop]) for stop in (end - 1, end))

    def is_made_up(self, leak: dict[str, Any]) -> bool:
        """Whether an issued token holds a piece of the alphabet or of the digits in order."""
        rel = relative_path(self._target, str(leak.get("File") or ""))
        first, last = positive_int(leak.get("StartLine")), positive_int(leak.get("EndLine"))
        start, end = positive_int(leak.get("StartColumn")), positive_int(leak.get("EndColumn"))
        if leak.get("RuleID") not in _ISSUED or rel is None or first != last:
            return False
        line = self._line(rel, first)
        if line is None or start is None or end is None:
            return False
        return _counts_up(line[max(0, start - 2) : end])

    def _line(self, rel: str, number: object) -> bytes | None:
        wanted = positive_int(number)
        if wanted is None:
            return None
        if rel not in self._lines:
            path = self._target / rel
            try:
                small = path.stat().st_size <= _MAX_FILE_BYTES
                self._lines = {rel: path.read_bytes().split(b"\n") if small else []}
            except OSError:
                self._lines = {rel: []}
        lines = self._lines[rel]
        if wanted > len(lines) or len(lines[wanted - 1]) > _MAX_LINE_BYTES:
            return None
        return lines[wanted - 1]


def _ends_with_name(text: bytes) -> bool:
    if text[6:7] in (b"*", b"/") or b"*>" in text:  # a comment holds free text
        return False
    quote = None
    for byte in text:
        if quote is None and byte in b"\"'":
            quote = byte
        elif byte == quote:
            quote = None
    return quote is None and _COBOL_WORD.search(text.rstrip(b" \t\r),.")) is not None


def _counts_up(text: bytes) -> bool:
    run = 1
    text = text.lower()
    for before, after in pairwise(text):
        run = run + 1 if after == before + 1 and bytes([before, after]).isalnum() else 1
        if run >= _RUN:
            return True
    return False
