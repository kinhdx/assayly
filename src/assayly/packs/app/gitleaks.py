"""Hard-coded secrets, found by gitleaks in the files of the target (not its git history)."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, ClassVar

from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.app._dbt_config import harmless_option_ends
from assayly.packs.app._secret_values import SecretValues
from assayly.packs.app._tools import (
    REDACTED,
    ToolError,
    assigned_name,
    cwe,
    data_file,
    load_json,
    location,
    plausible_name,
    positive_int,
    relative_path,
    run_tool,
)


class GitleaksCheck(Check):
    id = "app.gitleaks"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "Hard-coded secrets"
    description = (
        "Runs gitleaks over the target's files with its default rules. The target's own gitleaks "
        "config, ignore file and gitleaks:allow comments are ignored, and secrets are redacted."
    )
    required_tools: ClassVar[tuple[str, ...]] = ("gitleaks",)
    # gitleaks' default config skips some paths (images, lockfiles and the like), so no count.
    reads_all_types: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        with data_file("gitleaks.toml") as config:
            result = run_tool(
                ctx,
                [
                    "gitleaks",
                    "dir",
                    "--no-banner",
                    "--log-level",
                    "error",
                    "--redact",
                    "--config",
                    str(config),
                    # Points at our data directory, which has no .gitleaksignore of the target's.
                    "--gitleaks-ignore-path",
                    str(config.parent),
                    "--ignore-gitleaks-allow",
                    "--report-format",
                    "json",
                    "--report-path",
                    "-",
                    "--exit-code",
                    "0",
                    ".",
                ],
                ok_codes={0},
            )
        leaks = load_json(result.stdout, "gitleaks")
        if not isinstance(leaks, list):
            raise ToolError("gitleaks report is not a JSON list")
        if not all(isinstance(leak, dict) for leak in leaks):
            raise ToolError("gitleaks report entry is not an object")
        tool = ctx.tool("gitleaks")
        names = _Names(ctx.target, leaks)
        options, values = _OptionNames(ctx.target), SecretValues(ctx.target)
        findings = [
            self._finding(ctx, leak, tool, names, made_up=values.is_made_up(leak))
            for leak in leaks
            if not options.matched(leak)
            and not (leak.get("RuleID") in _GENERIC_RULES and values.is_cobol_name(leak))
        ]
        return findings + self._suppressed(ctx, tool)

    @staticmethod
    def _suppressed(ctx: CheckContext, tool: ToolInfo) -> list[Finding]:
        """Entries of the target's own ``.gitleaksignore``, which gitleaks always applies.

        gitleaks reads ``<scanned dir>/.gitleaksignore`` regardless of ``--gitleaks-ignore-path``,
        and no flag disables it. Each suppressed fingerprint is reported for review instead, so the
        target cannot hide a secret silently.
        """
        ignore = ctx.target / ".gitleaksignore"
        if ignore.is_symlink():
            # gitleaks follows it; its content may live outside the target, so it is not read.
            return [
                ctx.finding(
                    rule_id="secret/suppressed-by-target",
                    title="Secret findings may be suppressed by a symlinked .gitleaksignore",
                    message=(
                        ".gitleaksignore is a symlink, which gitleaks follows and applies. Its "
                        "entries were not read; confirm which secrets it hides."
                    ),
                    severity=Severity.HIGH,
                    tool=tool,
                    locations=[Location(path=".gitleaksignore")],
                    classifications=[cwe(798)],
                    remediation="Replace the symlink with the reviewed entries, or remove it.",
                )
            ]
        if not ignore.is_file():
            return []
        findings = []
        lines = ignore.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        for number, raw in enumerate(lines, 1):
            entry = raw.strip()
            if not entry or entry.startswith("#"):
                continue
            path, rule, line = _parse_fingerprint(entry)
            where = location(ctx.target, path, line) if path else None
            own = Location(path=ignore.name, start_line=number, end_line=number)
            findings.append(
                ctx.finding(
                    rule_id="secret/suppressed-by-target",
                    title="Secret finding suppressed by the target's .gitleaksignore",
                    message=(
                        f"{ignore.name} line {number} hides gitleaks rule {rule or 'unknown'!r}"
                        + (f" at {where.path}:{where.start_line}" if where else "")
                        + ". Confirm the value is not a real credential."
                    ),
                    severity=Severity.HIGH,
                    tool=tool,
                    locations=[where, own] if where else [own],
                    classifications=[cwe(798)],
                    remediation="Remove the entry and rotate the secret, or record why it is safe.",
                )
            )
        return findings

    @staticmethod
    def _finding(
        ctx: CheckContext, leak: dict[str, Any], tool: ToolInfo, names: _Names, *, made_up: bool
    ) -> Finding:
        rule = str(leak.get("RuleID") or "unknown")
        where = location(
            ctx.target, str(leak.get("File") or ""), leak.get("StartLine"), leak.get("EndLine")
        )
        if where is None:
            raise ToolError(f"gitleaks reported a path outside the target: {leak.get('File')!r}")
        # Only the rule, the position and the name the value is assigned to are kept: Match and
        # Secret are never copied, even redacted. The name tells two secrets in one file apart.
        name = names.of(leak, where)
        matched = (
            f"gitleaks rule {rule!r} matched"
            + (f" {name}" if name else "")
            + f" at {where.path}:{where.start_line} (value redacted)"
        )
        if rule in _GENERIC_RULES or made_up:
            # A keyword near an operator and any high-entropy word: configuration keys, column
            # names and hashes match as often as credentials, so a person has to look.
            # A made-up token has the format of a real one, but counts through the alphabet.
            why = (
                "The value holds letters or digits in order, as made-up samples do: confirm it is "
                "not in use."
                if made_up
                else "The generic rule matches any high-entropy word assigned to a "
                "name containing key, token, secret or similar: confirm it is a credential."
            )
            return ctx.finding(
                rule_id=f"secret/{rule}",
                title="Possible hard-coded secret",
                message=f"{matched}. {why}",
                severity=Severity.HIGH,
                tool=tool,
                locations=[where],
                classifications=[cwe(798)],
                remediation=(
                    "If the value is a credential: revoke and rotate it, load it from the "
                    "environment or a secret manager, and remove it from the repository history."
                ),
            )
        evidence = ctx.evidence(matched, location=where)
        return ctx.finding(
            rule_id=f"secret/{rule}",
            title="Hard-coded secret",
            message=f"{leak.get('Description') or 'Possible secret'} ({where.path})",
            severity=Severity.HIGH,
            tool=tool,
            locations=[where],
            evidence=[evidence],
            classifications=[cwe(798)],
            remediation=(
                "Revoke and rotate the credential, load it from the environment or a secret "
                "manager, and remove it from the repository history."
            ),
        )


# gitleaks rules that match on a keyword and entropy rather than a provider's token format.
_GENERIC_RULES = frozenset({"generic-api-key"})


def _parse_fingerprint(entry: str) -> tuple[str | None, str | None, int | None]:
    """Split ``[commit:]file:rule:line`` into (file, rule, line); unknown parts are None."""
    parts = entry.split(":")
    if len(parts) < 3 or not parts[-1].isdigit():
        return None, None, None
    if len(parts) >= 4 and re.fullmatch(r"[0-9a-f]{7,40}", parts[0]):
        parts = parts[1:]
    return ":".join(parts[:-2]), parts[-2], int(parts[-1])


# Bytes before a match read for its name: bounded decoding on long (minified) lines.
_PREFIX_BYTES = 1024
# Names are read from files up to this size only, so a large dump is never held in memory.
_MAX_FILE_BYTES = 10_000_000
# gitleaks reads files in chunks of about 100 KB; on a longer line its columns may count from a
# chunk rather than the line, so no name is read there.
_MAX_LINE_BYTES = 100_000


def _before_secret(leak: dict[str, Any]) -> str | None:
    """The part of gitleaks' match before the secret (redacted or not), or None.

    The secret ends a match, give or take a closing quote, so its last occurrence is taken.
    """
    match, secret = leak.get("Match"), leak.get("Secret")
    if not isinstance(match, str):
        return None
    value = secret if isinstance(secret, str) and secret else REDACTED
    index = match.rfind(value)
    return match[:index] if index >= 0 else None


class _OptionNames:
    """Tells hits whose "secret" is the name of a dbt ``config()`` option (see ``_dbt_config``)."""

    def __init__(self, target: Path) -> None:
        self._target = target
        self._ends: dict[str, set[tuple[int, int]]] = {}

    def matched(self, leak: dict[str, Any]) -> bool:
        rel = relative_path(self._target, str(leak.get("File") or ""))
        line, column = positive_int(leak.get("EndLine")), positive_int(leak.get("EndColumn"))
        if (
            leak.get("RuleID") not in _GENERIC_RULES
            or rel is None
            or not rel.lower().endswith(".sql")
            or line is None
            or column is None
        ):
            return False
        if rel not in self._ends:
            self._ends[rel] = self._read(self._target / rel)
        # The match ends with the quote after "name=". Columns are one more than the real ones on
        # every line but the first (see ``_Names``); both readings are accepted.
        return any((line, column - offset) in self._ends[rel] for offset in (1, 2))

    @staticmethod
    def _read(path: Path) -> set[tuple[int, int]]:
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                return set()
            # On a line longer than a gitleaks chunk, columns may not count from its start.
            return harmless_option_ends(path.read_bytes(), _MAX_LINE_BYTES)
        except OSError:
            return set()


class _Names:
    """The name each secret is assigned to, read from gitleaks' match or from its source line.

    A name is never a value: it is dropped when it looks like a token, holds the leak's own
    (unredacted) secret, or may overlap the secret of another leak on its line.

    gitleaks columns count bytes and are one more than the real column on every line but the
    first of a file (v8.30). Both readings are tried; an off column can lose a name, and the
    one-column slack of the overlap check covers either reading.
    """

    def __init__(self, target: Path, leaks: list[dict[str, Any]]) -> None:
        self._target = target
        # Where each secret lies: on one line between byte columns, or anywhere on some lines.
        self._spans: dict[tuple[str | None, int], list[tuple[int, int, int]]] = {}
        self._wide: dict[str | None, list[tuple[int, int, int]]] = {}
        # Lines whose text before a match is needed (the match is the secret alone), with the
        # smallest and largest column on each.
        self._wanted: dict[str, dict[int, tuple[int, int]]] = {}
        self._windows: dict[str, dict[int, tuple[int, bytes]]] = {}
        for leak in leaks:
            rel = relative_path(target, str(leak.get("File") or ""))
            first, before = positive_int(leak.get("StartLine")), _before_secret(leak)
            last = max(positive_int(leak.get("EndLine")) or first or 0, first or 0)
            column, end_column = (
                positive_int(leak.get("StartColumn")),
                positive_int(leak.get("EndColumn")),
            )
            if first is None:  # somewhere in the file: assume the worst
                self._wide.setdefault(rel, []).append((id(leak), 1, sys.maxsize))
            elif first != last or column is None or end_column is None:
                self._wide.setdefault(rel, []).append((id(leak), first, last))
            else:
                # The secret starts after the text before it in the match, when that text maps
                # to the file byte for byte; otherwise the whole match counts as the secret.
                reliable = before is not None and "\n" not in before and "�" not in before
                start = column + (len(before.encode()) if before is not None and reliable else 0)
                if start > end_column:
                    start = column
                self._spans.setdefault((rel, first), []).append((id(leak), start, end_column))
            if rel is not None and first is not None and column is not None and before == "":
                low, high = self._wanted.setdefault(rel, {}).get(first, (column, column))
                self._wanted[rel][first] = (min(low, column), max(high, column))

    def of(self, leak: dict[str, Any], where: Location) -> str | None:
        line, column = where.start_line, positive_int(leak.get("StartColumn"))
        before = _before_secret(leak)
        if line is None or column is None or before is None:
            return None
        # A match with text before the secret holds its name or none; a match of the secret
        # alone leaves it to the source line.
        found = (
            self._from_match(before, column)
            if before
            else self._from_line(where.path, line, column)
        )
        if found is None or not plausible_name(found[0], leak.get("Secret")):
            return None
        name, start = found
        end = start + len(name.encode()) - 1
        if self._covered(leak, where.path, line, start, end):
            return None
        return name

    def _covered(self, leak: dict[str, Any], rel: str, line: int, start: int, end: int) -> bool:
        """True when another leak's secret may lie on ``line`` between byte columns start-end."""
        for other, first, last in self._wide.get(rel, []):
            if other != id(leak) and first <= line <= last:
                return True
        # One column of slack on each side: gitleaks columns may be one more than the real ones.
        return any(
            other != id(leak) and start <= end_column + 1 and secret_start - 1 <= end
            for other, secret_start, end_column in self._spans.get((rel, line), [])
        )

    @staticmethod
    def _from_match(before: str, column: int) -> tuple[str, int] | None:
        """From a match such as ``token = REDACTED``, with the name's byte column."""
        # A match over several lines, or with bytes gitleaks could not decode, has no reliable
        # columns: no name.
        if "\n" in before or "�" in before:
            return None
        found = assigned_name(before)
        if found is None:
            return None
        name, offset = found
        return name, column + len(before[:offset].encode())

    def _from_line(self, rel: str, line: int, column: int) -> tuple[str, int] | None:
        """From the text before the match on its line (most rules match the token alone)."""
        if rel not in self._windows:
            self._windows[rel] = _windows(self._target / rel, self._wanted.get(rel, {}))
        window = self._windows[rel].get(line)
        if window is None:
            return None
        offset, data = window
        for end in (column - 1, column - 2):
            start = max(offset, end - _PREFIX_BYTES)
            if end < 1 or end - offset > len(data):
                break
            # surrogateescape keeps one character per undecodable byte, so offsets stay bytes.
            # A cut line starts with NUL, which no name may follow.
            raw = data[start - offset : end - offset]
            text = ("\0" if start else "") + raw.decode("utf-8", errors="surrogateescape")
            found = assigned_name(text)
            if found is not None:
                name, at = found
                prefix = text[1 if start else 0 : at]
                return name, start + 1 + len(prefix.encode("utf-8", errors="surrogateescape"))
        return None


def _windows(path: Path, wanted: dict[int, tuple[int, int]]) -> dict[int, tuple[int, bytes]]:
    """For each wanted line, its bytes from before the smallest column to the largest, with
    their offset in the line. The file is read once, and only up to a size."""
    if not wanted:
        return {}
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return {}
        lines = path.read_bytes().split(b"\n")  # gitleaks counts newlines only
    except OSError:
        return {}
    windows = {}
    for number, (low, high) in wanted.items():
        if number > len(lines) or len(lines[number - 1]) > _MAX_LINE_BYTES:
            continue
        start = max(0, low - 2 - _PREFIX_BYTES)
        windows[number] = (start, lines[number - 1][start : max(start, high - 1)])
    return windows
