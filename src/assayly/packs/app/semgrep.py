"""Code patterns found by Semgrep with assayly's own rules (rules/*.yaml in this package).

Rules carry their assayly meaning in ``metadata.assayly``:

- ``id``, ``title``, ``severity``;
- ``status``: ``confirmed`` (a pattern that is present) or ``needs_review`` (for example a control
  that seems to be absent);
- ``test_severity``: the severity of a ``needs_review`` match in test code, when lower;
- ``redact``: never store a snippet (the match may contain a credential);
- ``name``: with ``redact``, the metavariable (for example ``$NAME``) that holds the variable
  or key name, kept so that two matches in one file stay apart; a value is never named. Semgrep
  reports bindings only inside the message, so such a rule ends its message with
  ``[assayly-name: $NAME]`` (the same metavariable), which is removed from the reported message;
- ``unless_file_matches``: drop the match when the file, with comments removed, shows the control.
  Controls tied to a particular app, router or route are expressed in the rule itself instead.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Any, ClassVar

from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Classification, Finding, Location, Severity, ToolInfo
from assayly.packs.app._tools import (
    VENDORED_DIRS,
    ToolError,
    cwe,
    identifier,
    links_inside,
    load_json,
    location,
    relative_path,
    rules_dir,
    run_tool,
)

OWASP_TOP_10 = "OWASP Top 10"
_SNIPPET_CHARS = 200
_EXCLUDED_DIRS = sorted(VENDORED_DIRS | {"vendor"})
# Test code is not served to users, so a match there is reported for review, not as confirmed.
_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|e2e|fixtures?)/|\.(test|spec)\.[cm]?[jt]sx?$"
    r"|(^|/)test_[^/]*\.py$|_test\.py$"
)

_NAME_MARKER = "[assayly-name: "
_RULE_TIMEOUT_SECONDS = 30
# Semgrep error types for a file it could not parse (e.g. "Syntax error", "Lexical error",
# ["PartialParsing", ...]); the file is reported for review, not failed.
_PARSE_ERROR = re.compile(r"(?i)syntax|lexical|pars")

Reader = Callable[[Path], str]


class SemgrepCheck(Check):
    id = "app.semgrep"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "Insecure code patterns and missing controls"
    description = (
        "Runs Semgrep with assayly's own rules for client-exposed credentials, permissive CORS, "
        "missing authorization, CSRF protection, security headers and rate limiting, and LLM SDK "
        "calls without a usable timeout or with retries switched off. The "
        "target's nosemgrep comments, .semgrepignore and .gitignore are not honoured."
    )
    required_tools: ClassVar[tuple[str, ...]] = ("semgrep",)
    reports_inputs: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        # Symlinks and junctions are excluded so Semgrep never reads files outside the target.
        excluded = [*_EXCLUDED_DIRS, *(f"/{rel}" for rel in links_inside(ctx.target))]
        excludes = [arg for pattern in excluded for arg in ("--exclude", pattern)]
        with rules_dir() as rules:
            result = run_tool(
                ctx,
                [
                    "semgrep",
                    "scan",
                    "--config",
                    str(rules),
                    "--json",
                    "--quiet",
                    "--metrics=off",
                    "--disable-version-check",
                    "--oss-only",
                    # The target must not be able to hide matches from the audit: no inline
                    # suppressions, no ignore files, and no size limit (Semgrep silently skips
                    # files over 1 MB by default).
                    "--disable-nosem",
                    "--no-git-ignore",
                    "--x-ignore-semgrepignore-files",
                    "--max-target-bytes",
                    "0",
                    # Per rule and file. A timeout fails the check, and Semgrep's 5 s default is
                    # reached by ordinary large files when jobs compete for the CPU; the whole
                    # run stays bounded by the run configuration's tool timeout.
                    "--timeout",
                    str(_RULE_TIMEOUT_SECONDS),
                    # One job: with several, a scan of the same files drops some taint matches
                    # (the SQL rule) from one run to the next, with no error. A single job
                    # gives the same results every run, for a modest cost in time.
                    "--jobs",
                    "1",
                    *excludes,
                    ".",
                ],
                ok_codes={0},
            )
        report = load_json(result.stdout, "semgrep")
        if not isinstance(report, dict) or not isinstance(report.get("results"), list):
            raise ToolError("semgrep report has no results list")
        if report.get("skipped_rules"):
            raise ToolError(f"semgrep skipped rules: {report['skipped_rules']!r}")
        scanned = (report.get("paths") or {}).get("scanned")
        if not isinstance(scanned, list):
            raise ToolError("semgrep report has no list of scanned paths")
        for raw in scanned:  # files at least one rule applies to, by language
            rel = relative_path(ctx.target, str(raw))
            if rel is not None:
                ctx.note_input(rel)
        tool = ctx.tool("semgrep")
        read: Reader = cache(_read)
        findings = [
            finding
            for match in report["results"]
            if (finding := self._finding(ctx, tool, match, read)) is not None
        ]
        unparsed = _unparsed_files(ctx.target, report.get("errors") or [])
        if unparsed:
            findings.append(self._unparsed(ctx, tool, unparsed))
        return findings

    @staticmethod
    def _finding(ctx: CheckContext, tool: ToolInfo, match: Any, read: Reader) -> Finding | None:
        if not isinstance(match, dict):
            raise ToolError("semgrep result is not an object")
        extra = match.get("extra") or {}
        meta = extra.get("metadata") or {}
        rule = meta.get("assayly")
        if not isinstance(rule, dict) or not rule.get("id"):
            raise ToolError(f"semgrep rule without assayly metadata: {match.get('check_id')!r}")
        start, end = match.get("start") or {}, match.get("end") or {}
        raw = str(match.get("path") or "")
        where = location(ctx.target, raw, start.get("line"), end.get("line"))
        if where is None:
            raise ToolError(f"semgrep reported a path outside the target: {raw!r}")
        path = ctx.target / where.path
        if _control_present(rule, read(path), path.suffix.lower()):
            return None
        confirmed = rule.get("status") == "confirmed"
        text, bound = _split_name(extra.get("message"))
        message = f"{text or rule['id']} ({where.path})"
        if confirmed and _TEST_PATH.search(where.path):
            confirmed = False
            message += " This is test code; confirm whether it ships."
        severity = str(rule.get("severity", "medium"))
        if rule.get("test_severity") and _TEST_PATH.search(where.path):
            severity = str(rule["test_severity"])
            message += " This is test code, where the text usually comes from the test itself."
        evidence = []
        if confirmed:
            redact = bool(rule.get("redact"))
            snippet = None if redact else _snippet(path, start.get("offset"), end.get("offset"))
            # Without a snippet, the name the rule's metadata points to (a metavariable holding a
            # variable or key name, never a value) tells two matches in one file apart.
            name = identifier(bound) if redact and rule.get("name") else None
            evidence.append(
                ctx.evidence(
                    f"Semgrep rule {rule['id']!r} matched"
                    + (f" {name}" if name else "")
                    + f" at {where.path}:{where.start_line}"
                    + (" (snippet withheld)" if redact else ""),
                    location=where,
                    snippet=snippet,
                )
            )
        return ctx.finding(
            rule_id=str(rule["id"]),
            title=str(rule.get("title") or rule["id"]),
            message=message,
            severity=Severity(severity),
            tool=tool,
            locations=[where],
            evidence=evidence,
            classifications=_classifications(meta),
            remediation=str(meta["remediation"]) if meta.get("remediation") else None,
        )

    @staticmethod
    def _unparsed(ctx: CheckContext, tool: ToolInfo, paths: list[Location]) -> Finding:
        # Files Semgrep could not parse were not fully analysed: say so instead of passing them.
        shown = ", ".join(p.path for p in paths[:10]) + (" ..." if len(paths) > 10 else "")
        return ctx.finding(
            rule_id="semgrep-files-not-analysed",
            title="Some files could not be analysed by Semgrep",
            message=f"Semgrep could not fully parse {len(paths)} file(s): {shown}.",
            severity=Severity.INFO,
            tool=tool,
            locations=paths,
            remediation="Review these files manually or fix their syntax.",
        )


def _control_present(rule: dict[str, Any], text: str, suffix: str) -> bool:
    """True when an absence rule's control shows in the file's code (comments do not count)."""
    unless = rule.get("unless_file_matches")
    if not unless:
        return False
    return re.search(str(unless), without_comments(text, suffix)) is not None


def without_comments(text: str, suffix: str) -> str:
    """Remove comments (Python ``#``; JavaScript ``//`` and ``/* */``), keeping string literals.

    A small scanner rather than a regex, so ``x();// note`` loses its comment and ``"a // b"``
    keeps its text. Newlines are kept.
    """
    python = suffix == ".py"
    quotes = "'\"" if python else "'\"`"
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in quotes:
            triple = python and text.startswith(ch * 3, i)
            delimiter = ch * 3 if triple else ch
            j = i + len(delimiter)
            while j < n and not text.startswith(delimiter, j):
                if text[j] == "\\":
                    j += 1
                elif text[j] == "\n" and not triple and ch != "`":
                    break  # unterminated single-line string
                j += 1
            j = min(n, j + len(delimiter))
            out.append(text[i:j])
            i = j
        elif (python and ch == "#") or (not python and text.startswith("//", i)):
            end = text.find("\n", i)
            i = n if end == -1 else end
        elif not python and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            comment = text[i : n if end == -1 else end + 2]
            out.append("\n" * comment.count("\n"))
            i = n if end == -1 else end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _unparsed_files(target: Path, errors: list[Any]) -> list[Location]:
    """Files Semgrep could not parse become locations. Any other error fails the check, including
    a per-file timeout or memory limit: the rules did not run on that file, so the scan is
    incomplete and must not pass."""
    paths: dict[str, Location] = {}
    for error in errors:
        raw = error.get("path") if isinstance(error, dict) else None
        kind = str(error.get("type", "")) if isinstance(error, dict) else ""
        if not raw or not _PARSE_ERROR.search(kind):
            message = error.get("message") if isinstance(error, dict) else error
            in_file = f" in {raw}" if raw else ""
            raise ToolError(f"semgrep error{in_file}: {kind or 'unknown'}: {str(message)[:300]}")
        where = location(target, str(raw))
        if where is None:
            raise ToolError(f"semgrep reported an error outside the target: {raw!r}")
        paths.setdefault(where.path, where)
    return sorted(paths.values(), key=lambda loc: loc.path)


def _classifications(meta: dict[str, Any]) -> list[Classification]:
    result = []
    for entry in meta.get("cwe") or []:
        number = re.fullmatch(r"CWE-(\d+)", str(entry))
        if number:
            result.append(cwe(int(number.group(1))))
    for entry in meta.get("owasp") or []:
        parts = re.fullmatch(r"(A\d\d):(\d{4})", str(entry))
        if parts:
            result.append(
                Classification(
                    taxonomy=OWASP_TOP_10, taxonomy_version=parts.group(2), id=str(entry)
                )
            )
    return result


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return ""


def _snippet(path: Path, start: object, end: object) -> str | None:
    """Exactly the matched code, by byte offsets, so nothing else on the line is stored."""
    if not isinstance(start, int) or not isinstance(end, int) or end <= start:
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return None
    text = data[start:end].decode("utf-8", errors="replace").strip()
    return text[:_SNIPPET_CHARS] or None


def _split_name(message: object) -> tuple[str, str | None]:
    """The rule message without its name marker, and the text Semgrep bound in the marker.

    Semgrep's JSON carries bound metavariables only interpolated into the message, so rules with
    a ``name`` end their message with ``[assayly-name: $NAME]``. Everything after the marker comes
    from the target, so it is always cut from the message and used only through ``identifier``.
    """
    if not isinstance(message, str):
        return "", None
    text, marker, bound = message.partition(_NAME_MARKER)
    if not marker:
        return message, None
    return text.rstrip(), bound[:-1] if bound.endswith("]") else None
