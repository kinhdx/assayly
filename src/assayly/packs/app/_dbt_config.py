"""Option names in dbt ``{{ config(...) }}`` calls that gitleaks' generic rule reads as secrets.

The rule looks for a keyword such as ``key``, a separator and a high-entropy word. In

    {{ config(strategy='merge_by_key', partition_by_expr='date_trunc(d)') }}

it finds ``key``, then the comma, and takes ``partition_by_expr=`` for the secret. An option's name
is code, not a value. But gitleaks does not look at that option's value any more, so the hit is
only noise when neither the name nor the value could be about a credential.
"""

from __future__ import annotations

import re

_CONFIG = re.compile(r"\{\{-?\s*config\s*\(")
_OPTION = re.compile(r"\s*([A-Za-z_]\w*)\s*=(?!=)")
# "key" alone is not here: `unique_key`, `sort_key` and the like name columns. Kinds of keys that
# are credentials are.
_CREDENTIAL_NAME = re.compile(
    r"access|account|api|auth|bearer|cert|client|cred|crypt|hmac|host_?key|key_?file|licen[cs]e"
    r"|master|passphrase|passw|pem|private|pwd|root|rsa|salt|secret|service|session|shared|sign"
    r"|ssh|token|webhook",
    re.IGNORECASE,
)
_WORD = re.compile(r"[^\s,()\[\]{}'\"]{8,}")
_LONG_WORD = 20


def harmless_option_ends(source: bytes, max_line_bytes: int) -> set[tuple[int, int]]:
    """(line, byte column) of the ``=`` after each option name that is safe to ignore, 1-based.

    An option is left out, so a hit on it is still reported, when its name suggests a credential or
    its value holds a word that could be one. A call that never closes and lines longer than
    ``max_line_bytes`` are not read.
    """
    text = source.decode("latin-1")  # one character per byte, so offsets are byte offsets
    ends: set[tuple[int, int]] = set()
    line, line_start, line_end = 1, 0, _line_end(text, 0)
    position = 0
    while call := _CONFIG.search(text, position):
        options, end = _options(text, call.end())
        if end is None:
            break
        for name, equals, value in options:
            if equals > line_end:  # each line is looked at once, however many options it has
                line += text.count("\n", line_end, equals)
                line_start = text.rfind("\n", line_end, equals) + 1
                line_end = _line_end(text, equals)
            if line_end - line_start > max_line_bytes:
                continue
            # The name is what gitleaks matched, so it is held to the same test as the value.
            if not (
                _CREDENTIAL_NAME.search(name) or _may_hold_secret(name) or _may_hold_secret(value)
            ):
                ends.add((line, equals - line_start + 1))
        position = end
    return ends


def _line_end(text: str, start: int) -> int:
    end = text.find("\n", start)
    return len(text) if end == -1 else end


def _options(text: str, start: int) -> tuple[list[tuple[str, int, str]], int | None]:
    """The call's options as (name, offset of ``=``, value), and the offset after the call."""
    options: list[tuple[str, int, str]] = []
    depth, i, argument = 1, start, start
    while i < len(text):
        ch = text[i]
        if ch in "'\"":
            i += 1
            while i < len(text) and text[i] != ch:
                i += 2 if text[i] == "\\" else 1
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if depth == 0 or (depth == 1 and ch == ","):
            if option := _OPTION.match(text, argument, i):
                options.append((option.group(1), option.end() - 1, text[option.end() : i]))
            argument = i + 1
            if depth == 0:
                return options, i + 1
        i += 1
    return options, None


def _may_hold_secret(text: str) -> bool:
    """True when a word of eight characters or more has a digit, or is very long and in one piece.

    Column names and SQL expressions are made of short words, or of words joined by underscores.
    """
    return any(
        re.search(r"\d", word) or max(map(len, word.split("_"))) >= _LONG_WORD
        for word in _WORD.findall(text)
    )
