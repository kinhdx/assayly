"""Capabilities a server gave up in a later release, unless an argument turns them back on.

The catalog names the release (``since``) and the arguments (``unless_args``). The capability is
dropped only when the configuration surely runs a guarded release: a version that cannot be read
keeps it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from assayly.models import Capability

_VERSION = re.compile(r"\d{1,9}(?:\.\d{1,9}){0,9}")
_CONSTRAINT = re.compile(r"(===|==|~=|!=|>=|<=|>|<)\s*([^\s,;]+)")


@dataclass(frozen=True)
class Guard:
    capability: Capability
    since: str
    unless_args: tuple[str, ...]

    def applies(self, spec: str | None, args: list[str]) -> bool:
        """Whether the Python package ``spec``, started with ``args``, runs with the guard on."""
        if spec is None or any(_is_flag(arg, flag) for arg in args for flag in self.unless_args):
            return False
        return _reaches(spec, self.since)


def _is_flag(arg: str, flag: str) -> bool:
    """argparse also accepts a flag cut short (``--allow-private``)."""
    return len(arg) > 2 and arg.startswith("--") and flag.startswith(arg)


def _reaches(spec: str, since: str) -> bool:
    """Whether the newest release ``spec`` allows is ``since`` or later, as far as it can be read.

    ``pkg`` and ``pkg@latest`` take the newest release, and so does a range up to its upper limit:
    it is late enough when it starts at ``since`` or later, or when it allows ``since`` itself.
    """
    first = _parsed(since)
    requirement = spec.split(";", 1)[0].strip()
    rest = re.sub(r"^[A-Za-z0-9._-]+(?:\[[^\]]*\])?\s*", "", requirement)
    if not rest or rest == "@latest":
        return True
    if rest.startswith("@"):
        return _at_least(rest[1:].strip(), first)
    constraints = _CONSTRAINT.findall(rest)
    if _CONSTRAINT.sub("", rest).strip(" ,"):  # something this reading does not know
        return False
    if any(op in ("==", "===", "~=", ">=", ">") and _at_least(v, first) for op, v in constraints):
        return True
    return all(_allows(op, _parsed(v), first) for op, v in constraints)


def _allows(op: str, bound: tuple[int, ...] | None, first: tuple[int, ...] | None) -> bool:
    """Whether a constraint leaves ``first`` or a later release open."""
    if bound is None or first is None:
        return False
    return (
        op in (">=", ">", "!=") or (op == "<" and bound > first) or (op == "<=" and bound >= first)
    )


def _at_least(version: str, first: tuple[int, ...] | None) -> bool:
    parsed = _parsed(version)
    return parsed is not None and first is not None and parsed >= first


def _parsed(version: str) -> tuple[int, ...] | None:
    """A plain release number; pre-releases, wildcards and variables are not read."""
    if not _VERSION.fullmatch(version):
        return None
    return tuple(int(part) for part in version.split("."))
