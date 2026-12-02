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
from markupsafe import Markup

from assayly.reporting.profile import Profile

# Characters that can start inline markup, a link, raw HTML, a heading or a table cell.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>#|~])")
_LINE_START = re.compile(r"^(\d*)([-+=.)])")
# An "&" that would start a character reference; any other "&" is shown as itself.
_ENTITY = re.compile(r"&(?=#?\w+;)")
_CONTROL = re.compile("[\\x00-\\x1f\\x7f\\u2028\\u2029]+")


def md_escape(text: str) -> str:
    """Text that renders as itself inside a Markdown paragraph or table cell, on one line."""
    text = _ENTITY.sub("&amp;", _CONTROL.sub(" ", text))
    text = _MD_SPECIAL.sub(r"\\\1", text.strip())
    # A value may open a list item or line: neutralise list, rule and setext markers there.
    return _LINE_START.sub(r"\1\\\2", text)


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
