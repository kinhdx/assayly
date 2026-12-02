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
    return env
