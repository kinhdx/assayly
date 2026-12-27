"""Template environments for human reports.

Values from the target (paths, table names, messages) are hostile, so every ``{{ value }}`` is
escaped by the environment itself: a template cannot forget to. Only ``Markup`` values, built by
the template author, pass through unchanged.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from jinja2 import ChoiceLoader, Environment, FileSystemLoader, PackageLoader, StrictUndefined
from markupsafe import Markup, escape

from assayly.models import ToolInfo
from assayly.reporting.profile import Profile

# Characters that can start inline markup, a link, raw HTML, a heading or a table cell.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>#|~])")
# Markers that open a block when a value starts a line (CommonMark): a bullet or an ordered
# list item followed by a space, or a line made only of '-' or '=' (thematic break, setext).
_BULLET = re.compile(r"^([ \t]*)([-+])(?=[ \t]|$)")
_ORDERED = re.compile(r"^([ \t]*\d{1,9})([.)])(?=[ \t]|$)")
_RULE_LINE = re.compile(r"^([ \t]*)([-=])(?=[-= \t]*$)")
_CODE_INDENT = re.compile(r"^(?: {4,}| *\t[ \t]*)")
# An "&" that would start a character reference; any other "&" is shown as itself.
_ENTITY = re.compile(r"&(?=#?\w+;)")
_CONTROL = re.compile("[\\x00-\\x1f\\x7f\\u2028\\u2029]+")
# An inline code span as checks write them in remediation text: `name`.
_CODE_SPAN = re.compile(r"`([^`\n]+)`")


def md_escape(text: str) -> str:
    """Text that renders as itself inside a Markdown paragraph or table cell, on one line."""
    text = _ENTITY.sub("&amp;", _CONTROL.sub(" ", text))
    # Four columns of leading blanks would start an indented code block at a line start.
    text = _CODE_INDENT.sub(" ", text)
    text = _MD_SPECIAL.sub(r"\\\1", text)
    # A value may start a line: neutralise list, rule and setext markers there.
    text = _RULE_LINE.sub(r"\1\\\2", _BULLET.sub(r"\1\\\2", text))
    return _ORDERED.sub(r"\1\\\2", text)


def html_escape(text: str) -> str:
    """Text that renders as itself in HTML element content and quoted attribute values."""
    return str(escape(_CONTROL.sub(" ", text)))


def code_spans(text: str, escape: Callable[[str], str]) -> Markup:
    """``text`` escaped for the format, with its `code spans` rendered as code.

    Text outside the spans goes through ``escape``; text inside is escaped for HTML, or kept
    literal in a Markdown code span (which renders no markup). Spans never cross a line.
    """
    if escape is not html_escape and escape is not md_escape:
        return Markup(escape(text))  # noqa: S704 - escaped; unknown formats get no spans
    html = escape is html_escape
    parts: list[str] = []
    pos = 0
    for match in _CODE_SPAN.finditer(text):
        parts.append(escape(text[pos : match.start()]))
        inner = _CONTROL.sub(" ", match.group(1))
        parts.append(f"<code>{html_escape(inner)}</code>" if html else f"`{inner}`")
        pos = match.end()
    parts.append(escape(text[pos:]))
    return Markup("".join(parts))  # noqa: S704 - every part is escaped above


def tool_label(tool: ToolInfo) -> str:
    """Name and version once each: some tools print their own name as part of the version."""
    version = re.sub(rf"(?i)\b(?:{re.escape(tool.name)}|version)\b:?", " ", tool.version)
    return " ".join([tool.name, *version.split()])


def _finalize(escape: Callable[[str], str]) -> Callable[[Any], str]:
    def finalize(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, Markup):
            return str(value)
        return escape(str(value))

    return finalize


def environment(profile: Profile, escape: Callable[[str], str] = md_escape) -> Environment:
    """A Jinja environment that escapes every output with ``escape`` and loads templates from the
    profile's template directory first, then the shipped ones."""
    loaders: list[Any] = []
    if profile.templates is not None:
        loaders.append(FileSystemLoader(profile.templates))
    loaders.append(PackageLoader("assayly.reporting", "templates"))
    env = Environment(
        loader=ChoiceLoader(loaders),
        autoescape=False,  # noqa: S701 - every output is escaped by `finalize`
        finalize=_finalize(escape),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.globals["raw"] = Markup
    env.filters["tool"] = tool_label
    env.filters["code"] = lambda value: code_spans(str(value), escape)
    return env
