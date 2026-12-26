"""Capabilities a server gave up in a later release, unless an argument turns them back on.

The catalog names the release (``since``) and the arguments (``unless_args``). Three answers are
possible: the configuration surely runs a guarded release, surely does not, or does not settle it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from assayly.models import Capability

_VERSION = re.compile(r"\d{1,9}(?:\.\d{1,9}){0,9}")
_CONSTRAINT = re.compile(r"(===|==|~=|!=|>=|<=|>|<)\s*([^\s,;]+)")
# Constraints that nothing older than their version meets.
_LOWER = {"==", "===", "~=", ">=", ">"}
# Options of uvx and pipx, and uv's variables for them, that can pick another release than the
# newest one: ``@latest`` settles nothing next to them.
_SELECTS = {
    "--resolution", "--exclude-newer", "--exclude-newer-package", "--constraints", "--constraint",
    "-c", "--with", "--with-requirements", "--offline", "--pip-args",
    "UV_RESOLUTION", "UV_EXCLUDE_NEWER", "UV_CONSTRAINT", "UV_OFFLINE",
}  # fmt: skip
# These replace the version in the package spec, so the spec says nothing.
_REPLACES = {"--overrides", "--override", "UV_OVERRIDE"}

Version = tuple[int, ...]


@dataclass(frozen=True)
class Guard:
    capability: Capability
    since: str
    unless_args: tuple[str, ...]

    def holds(self, spec: str | None, args: list[str], env_keys: list[str]) -> bool | None:
        """Whether the Python package ``spec``, started with ``args``, runs with the guard on.

        None when the configuration does not settle it.
        """
        if any(_is_flag(arg, flag) for arg in args for flag in self.unless_args):
            return False
        options = {arg.partition("=")[0] for arg in args} | set(env_keys)
        if spec is None or options & _REPLACES:
            return None
        return _reaches(spec, self.since, latest=not options & _SELECTS)


def _is_flag(arg: str, flag: str) -> bool:
    """argparse also accepts a flag cut short (``--allow-private``)."""
    return len(arg) > 2 and arg.startswith("--") and flag.startswith(arg)


def _reaches(spec: str, since: str, *, latest: bool = True) -> bool | None:
    """Whether the release ``spec`` runs is ``since`` or later; None when it may be either.

    A runner looks for the newest release only the first time, then reuses the one it has cached or
    installed. So a spec that allows older releases settles nothing; only ``@latest`` asks again,
    unless other options pick the release (``latest`` is false).
    """
    first = _parsed(since)
    requirement = spec.split(";", 1)[0].strip()
    rest = re.sub(r"^[A-Za-z0-9._-]+(?:\[[^\]]*\])?\s*", "", requirement)
    if rest == "@latest":
        return True if latest else None
    if rest.startswith("@"):
        rest = "==" + rest[1:].strip()
    if first is None or _CONSTRAINT.sub("", rest).strip(" ,"):  # not known to this reading
        return None
    # Every constraint has to be met, so one that is clear settles it whatever the others say.
    for op, text in _CONSTRAINT.findall(rest):
        bound = _parsed(text)
        if bound is None:
            continue
        if op in _LOWER and _key(bound) >= _key(first):
            return True
        if _only_before(op, bound, first):
            return False
    return None


def _only_before(op: str, bound: Version, first: Version) -> bool:
    """Whether everything the constraint allows is older than ``first``."""
    if op == "~=":  # ~=2026.8.18 is >=2026.8.18 and 2026.8.*
        return first[: len(bound) - 1] > bound[:-1]
    if op in {"==", "===", "<="}:
        return _key(bound) < _key(first)
    return op == "<" and _key(bound) <= _key(first)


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
