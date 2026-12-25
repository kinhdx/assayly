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
# Constraints that nothing older than their version meets.
_LOWER = {"==", "===", "~=", ">=", ">"}

Version = tuple[int, ...]
_NEWEST: Version = (10**9,)  # later than any version read here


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

    ``pkg`` and ``pkg@latest`` take the newest release. A range is late enough when it starts at
    ``since`` or later, or when it leaves open ``since`` itself, a later release it names, or
    everything after them. Releases it does not name are not guessed.
    """
    first = _parsed(since)
    requirement = spec.split(";", 1)[0].strip()
    rest = re.sub(r"^[A-Za-z0-9._-]+(?:\[[^\]]*\])?\s*", "", requirement)
    if not rest or rest == "@latest":
        return True
    if rest.startswith("@"):
        rest = "==" + rest[1:].strip()
    if _CONSTRAINT.sub("", rest).strip(" ,"):  # something this reading does not know
        return False
    constraints = [(op, _parsed(version)) for op, version in _CONSTRAINT.findall(rest)]
    known = [(op, bound) for op, bound in constraints if bound is not None]
    if first is None or len(known) < len(constraints):
        return False
    if any(op in _LOWER and _key(bound) >= _key(first) for op, bound in known):
        return True
    later = [bound for _, bound in known if _key(bound) > _key(first)]
    return any(all(_allows(op, b, v) for op, b in known) for v in (first, *later, _NEWEST))


def _allows(op: str, bound: Version, version: Version) -> bool:
    ours, theirs = _key(version), _key(bound)
    if op == "~=":  # ~=2026.8 is >=2026.8 and 2026.*
        return len(bound) > 1 and ours >= theirs and version[: len(bound) - 1] == bound[:-1]
    return {
        "==": ours == theirs,
        "===": ours == theirs,
        "!=": ours != theirs,
        ">=": ours >= theirs,
        "<=": ours <= theirs,
        ">": ours > theirs,
        "<": ours < theirs,
    }[op]


def _key(version: Version) -> Version:
    """Without trailing zeros, which do not count: 2026.10.10.0 is 2026.10.10."""
    end = len(version)
    while end and version[end - 1] == 0:
        end -= 1
    return version[:end]


def _parsed(version: str) -> Version | None:
    """A plain release number; pre-releases, wildcards and variables are not read."""
    if not _VERSION.fullmatch(version):
        return None
    return tuple(int(part) for part in version.split("."))
