"""Reading JSON with comments (JSONC), as VS Code and other editors allow in their settings.

Comments (``//`` and ``/* */``) and trailing commas are removed outside string literals; newlines
are kept so that line numbers still match the original file.
"""

from __future__ import annotations

import json
from typing import Any


def strip_jsonc(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if char == '"':
            end = i + 1
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[i : end + 1])
            i = end + 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end == -1 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated block comment")
            stop = end + 2
            # Keep the line count, and a separator so "1/*c*/2" does not become "12".
            out.append("\n" * text.count("\n", i, stop) or " ")
            i = stop
        else:
            out.append(char)
            i += 1
    return _drop_trailing_commas("".join(out))


def _drop_trailing_commas(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if char == '"':
            end = i + 1
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[i : end + 1])
            i = end + 1
            continue
        if char == ",":
            ahead = i + 1
            while ahead < n and text[ahead] in " \t\r\n":
                ahead += 1
            if ahead < n and text[ahead] in "]}":
                i += 1
                continue
        out.append(char)
        i += 1
    return "".join(out)


def load_jsonc(text: str) -> Any:
    """Parse JSON that may contain comments and trailing commas. Raises ``ValueError``."""
    return json.loads(strip_jsonc(text.removeprefix("﻿")))
