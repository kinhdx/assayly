"""Reading coding-agent settings and agent commands, shared with the proof tests.

Standard library only: proof tests embed this module, so they judge a file exactly as the check.

- A setting rule names a key path in a parsed configuration file and what is risky there: exact
  ``values`` (type and value) or a ``pattern`` a string must match whole. A list holds risky
  entries; any other value is risky itself. ``when`` / ``unless`` are setting rules that must
  (or must not) also find something in the same file. ``overridden_by`` names lists (deny, ask)
  that take precedence: an entry with an equivalent entry there is not risky.
- A command rule names an agent's programs, the keys that pass flags to it (``claude_args``) and
  flag sequences that remove approvals. ``package.json`` scripts are read as JSON; other files
  line by line, as a shell reads them (quotes, comments, ``;``, ``&&``, ``||``, ``|``, ``&``,
  subshells), with a trailing backslash continuing a line and a YAML block scalar under one of
  the keys (``claude_args: |``) belonging to it. The program must start its command, after YAML
  keys and list dashes, Dockerfile instructions, ``NAME=value`` assignments, a Make ``@`` / ``+``
  prefix and launchers (``npx``, ``sudo``, ``env``, ``pnpm dlx`` ...): a program named as an
  argument (``echo "claude ..."``, ``pip uninstall gemini -y``) or a launcher's own ``-y`` never
  counts. A line a shell could not parse (an unclosed quote) is skipped.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_left
from typing import Any

_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_WHOLE = re.compile(r"(?:\([ \t]*:?\*[ \t]*\)|__\*)$")
_LAUNCHERS = frozenset({"npx", "bunx", "uvx", "sudo", "env", "exec", "time", "nohup", "command"})
_LAUNCHER_PAIRS = frozenset({("pnpm", "dlx"), ("yarn", "dlx"), ("pipx", "run"), ("npm", "exec")})
_DOCKERFILE = frozenset({"RUN", "CMD", "ENTRYPOINT"})
# Shell words that come before a command: `if claude ...; then claude ...; fi`.
_CONTROL = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "{"})
# The delimiter is a whole word: quoted (`'EOF'`, `"EOF"`, `\EOF`) or a plain word. A word the
# pattern cannot read whole (`<<E"OF"`) opens no heredoc, so the lines after it are read as
# commands.
_HEREDOC = re.compile(
    r"(?<!<)<<(?!<)-?[ \t]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\?([^\s;&|<>()'\"\\]+))"
    r"(?![^\s;&|<>()])"
)
# How far a quoted argument may run over lines in a shell script, and how many such reads one
# file gets: bounded so a file of unbalanced quotes stays linear.
_QUOTE_LINES = 100
_QUOTE_CHARS = 20_000
_QUOTE_TRIES = 200
# Programs that run the heredoc they read as a script (and Dockerfile `RUN <<EOF`).
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "RUN"})
_FOLDED = re.compile(r"^([ \t]*)(?:-[ \t]+)?[\w.-]+[ \t]*:[ \t]*>[-+0-9]*[ \t]*$")
_INDENT = re.compile(r"^([ \t]*)(-[ \t]+)?")
_BLOCK_SCALAR = re.compile(r"^[|>][-+0-9]*[ \t]*$")


# --- settings -----------------------------------------------------------------------------------


def value_at(data: Any, path: list[str]) -> tuple[bool, Any]:
    """(True, value) at the key path of nested mappings, or (False, None) when it is absent."""
    node = data
    for key in path:
        if not isinstance(node, dict) or key not in node:
            return False, None
        node = node[key]
    return True, node


def _risky(value: Any, rule: dict[str, Any]) -> bool:
    if any(type(value) is type(wanted) and value == wanted for wanted in rule.get("values") or []):
        return True
    pattern = rule.get("pattern")
    return (
        isinstance(pattern, str) and isinstance(value, str) and bool(re.fullmatch(pattern, value))
    )


def _whole(entry: Any) -> Any:
    """A permission entry without a catch-all suffix: ``Bash(*)`` reads as ``Bash``."""
    return _WHOLE.sub("", entry.strip()) if isinstance(entry, str) else entry


def shown(value: Any) -> str:
    """A setting value as the configuration file writes it."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def setting_hits(data: Any, rule: dict[str, Any]) -> list[str]:
    """The risky values (or list entries) the rule finds in the parsed file, as written."""
    found, value = value_at(data, rule["path"])
    if not found:
        return []
    if rule.get("when") and not setting_hits(data, rule["when"]):
        return []
    if rule.get("unless") and setting_hits(data, rule["unless"]):
        return []
    overriding: set[Any] = set()
    for path in rule.get("overridden_by") or []:
        _, entries = value_at(data, path)
        if isinstance(entries, list):
            overriding |= {_whole(e) for e in entries if isinstance(e, str)}
    items = value if isinstance(value, list) else [value]
    return [
        shown(item)
        for item in items
        if _risky(item, rule) and not (isinstance(item, str) and _whole(item) in overriding)
    ]


# --- commands -----------------------------------------------------------------------------------


def _program(token: str, programs: list[str]) -> bool:
    """``claude``, ``/usr/bin/claude`` or ``@anthropic-ai/claude-code@1.2.3``."""
    base = re.split(r"[/\\]", token)[-1]
    if "@" in base[1:]:
        base = base[: base.index("@", 1)]
    return base in programs


def _clean(token: str) -> str:
    """Without brackets and commas around it (Dockerfile exec form) or a Make ``@`` / ``+``."""
    return token.lstrip("[{@+").rstrip(",]}")


def _substitution_end(text: str, start: int) -> int:
    """Index of the ``)`` closing the ``$(`` whose ``(`` is at ``start``, or -1."""
    depth, i, quote = 0, start, ""
    while i < len(text):
        char = text[i]
        if char == "\\":
            i += 2
            continue
        if quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _shell_segments(
    text: str, newlines: bool = True, substitutions: bool = True
) -> list[list[str]] | None:
    """The words of each simple command in ``text``, as a POSIX shell splits it.

    Quotes are removed but keep what they hold as one word, so a quoted ``;`` is text, not an
    operator. ``;``, ``&``, ``|``, ``(``, ``)``, a backtick and (when ``newlines``) an unquoted
    newline end a command; ``#`` starting a word comments out the rest of the line; a backslash
    escapes the next character. A ``$(...)`` or backtick substitution inside double quotes runs,
    so its commands are read too. None when a quote is never closed.
    """
    segments: list[list[str]] = [[]]
    nested: list[list[str]] = []
    word: list[str] = []
    started = False
    unclosed = False  # after one unclosed substitution, later ones are not searched for again
    i, size = 0, len(text)

    def finish() -> None:
        nonlocal started
        if started:
            segments[-1].append("".join(word))
            word.clear()
            started = False

    while i < size:
        char = text[i]
        if char == "\\" and i + 1 < size:
            if text[i + 1] != "\n":  # a backslash-newline joins the lines
                word.append(text[i + 1])
                started = True
            i += 2
            continue
        if char == "'":
            end = text.find("'", i + 1)
            if end < 0:
                return None
            word.append(text[i + 1 : end])
            started, i = True, end + 1
            continue
        if char == '"':
            started, i = True, i + 1
            while i < size and text[i] != '"':
                inner = None
                if not unclosed and text.startswith("$(", i):
                    end = _substitution_end(text, i + 1)
                    unclosed = end < 0
                    inner, skip = (text[i + 2 : end], end + 1) if end > 0 else (None, i)
                elif text[i] == "`":
                    end = text.find("`", i + 1)
                    inner, skip = (text[i + 1 : end], end + 1) if end > 0 else (None, i)
                if inner is not None:
                    nested.extend(_shell_segments(inner) or [])
                    word.append(text[i:skip])
                    i = skip
                    continue
                if text[i] == "\\" and i + 1 < size and text[i + 1] in '"\\$`':
                    i += 1
                word.append(text[i])
                i += 1
            if i >= size:
                return None
            i += 1
            continue
        if char == "#" and not started:
            while i < size and text[i] != "\n":
                i += 1
            continue
        if char == "&" and word and word[-1] in "<>":  # 2>&1 is a redirection
            word.append(char)
        elif char in ";&|()`" or (char == "\n" and newlines):
            finish()
            if segments[-1]:
                segments.append([])
        elif char in " \t\r\n":
            finish()
        else:
            word.append(char)
            started = True
        i += 1
    finish()
    return [segment for segment in segments + (nested if substitutions else []) if segment]


def _start(tokens: list[str], programs: list[str], keys: list[str]) -> int | None:
    """Index of the agent's program (or of a key passing flags to it) starting the command."""
    i = 0
    while i < len(tokens):
        word = tokens[i]
        if word.endswith(":") and word[:-1] in keys:
            return i
        if (
            word == "-"
            or word.endswith(":")
            or word in _DOCKERFILE
            or word in _CONTROL
            or _ASSIGNMENT.match(word)
        ):
            i += 1
            continue
        launcher = word in _LAUNCHERS
        if not launcher and i + 1 < len(tokens) and (word, tokens[i + 1]) in _LAUNCHER_PAIRS:
            i += 1
            launcher = True
        if launcher:
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):  # the launcher's options
                i += 1
            continue
        cleaned = _clean(word)
        return i if cleaned and _program(cleaned, programs) else None
    return None


def _arguments(tokens: list[str]) -> list[str]:
    out: list[str] = []
    for token in map(_clean, tokens):
        if token.startswith("-") and "=" in token:  # --flag=value reads as --flag value
            out.extend(token.split("=", 1))
        elif token:
            out.append(token)
    return out


def _script_lines(text: str) -> list[tuple[int, str, bool]]:
    """``package.json`` scripts: (line of the script's name, command).

    Raises ValueError for a file that is not JSON, or nested too deeply to parse.
    """
    try:
        data = json.loads(text)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return []
    start = text.find('"scripts"')
    out = []
    for name, command in scripts.items():
        if not isinstance(command, str):
            continue
        key = re.compile(re.escape(json.dumps(name, ensure_ascii=False)) + r"\s*:")
        found = key.search(text, max(start, 0))
        offset = found.start() if found else max(start, 0)
        out.append((text.count("\n", 0, offset) + 1, command, False))
    return out


def _unquoted(line: str) -> str:
    """``line`` with quoted text blanked and a ``#`` comment cut off: only shell syntax is left."""
    out, i, quote = [], 0, ""
    while i < len(line):
        char = line[i]
        if quote:
            if char == "\\" and quote == '"':
                out.append("  ")
                i += 2
                continue
            quote = "" if char == quote else quote
            out.append(" ")
        elif char in "'\"":
            quote = char
            out.append(" ")
        elif char == "\\":
            out.append("  ")
            i += 2
            continue
        elif char == "#" and (i == 0 or line[i - 1] in " \t;&|("):
            break
        else:
            out.append(char)
        i += 1
    return "".join(out)


def _runs_in_shell(command: str) -> bool:
    """Whether a shell is the program of one of the simple commands in ``command``."""
    # A shell inside a `$(...)` argument does not read the pipeline's input.
    for segment in _shell_segments(command, newlines=False, substitutions=False) or []:
        words = [w for w in segment if not _ASSIGNMENT.match(w) and w not in _LAUNCHERS]
        if words and words[0].rsplit("/", 1)[-1] in _SHELLS:
            return True
    return False


def _first_pipeline(line: str) -> str:
    """``line`` up to the first unquoted ``;``, ``&``, ``&&`` or ``||``: the pipeline that reads
    what a pipe ending the line before sends."""
    syntax = re.sub(r"[<>]&|&>", "  ", _unquoted(line)).replace("|&", "| ")
    cut = min(
        (p for p in (syntax.find(";"), syntax.find("&"), syntax.find("||")) if p >= 0),
        default=len(line),
    )
    return line[:cut].replace("|&", "| ")


class _LineIndex:
    """Finds the next line with a given text without reading the rest of the file each time."""

    def __init__(self, lines: list[str]) -> None:
        self._lines = lines
        self._positions: dict[str, list[int]] | None = None  # built on first use

    def next(self, text: str, start: int) -> int | None:
        """Index of the first line from ``start`` on that is ``text``, spaces around it aside."""
        if self._positions is None:
            self._positions = {}
            for number, line in enumerate(self._lines):
                self._positions.setdefault(line.strip(), []).append(number)
        found = self._positions.get(text, [])
        at = bisect_left(found, start)
        return found[at] if at < len(found) else None


def _heredoc_text(line: str, lines: list[str], index: int, line_index: _LineIndex) -> set[int]:
    """Indexes of the lines that are heredoc text, for the heredocs ``line`` opens.

    Bodies follow ``index`` in the order the heredocs are opened. A body fed to a shell, before
    or after a pipe (``bash <<EOF``, ``cat <<EOF | sh``, ``cat <<EOF |& sh``, a pipe continued on
    the line after the bodies, Dockerfile ``RUN <<EOF``), runs, so it is not text; any other
    body (``cat <<'EOF'``) is, with its delimiter line. A ``<<`` in quotes or a comment opens
    nothing, and a heredoc whose delimiter never comes ends the search.
    """
    # 2>&1 and &> are redirections, and |& is a pipe: none of them ends a pipeline.
    syntax = re.sub(r"[<>]&|&>", "  ", _unquoted(line)).replace("|&", "| ")
    piped_on = syntax.rstrip().endswith("|") and not syntax.rstrip().endswith("||")
    bodies: list[tuple[int, int, bool, bool]] = []  # (first, last, runs, reaches the line end)
    shells: dict[tuple[int, int], bool] = {}  # per pipeline: several heredocs may share one
    for found in _HEREDOC.finditer(line):
        if syntax[found.start() : found.start() + 2] != "<<":  # quoted or in a comment
            continue
        start = max(syntax.rfind(";", 0, found.start()), syntax.rfind("&", 0, found.start())) + 1
        ends = [p for p in (syntax.find(";", found.end()), syntax.find("&", found.end())) if p >= 0]
        stop = min(ends) if ends else len(syntax)
        if (start, stop) not in shells:
            shells[start, stop] = any(
                word.rsplit("/", 1)[-1] in _SHELLS
                for word in re.split(r"[\s|()]+", syntax[start:stop])
            ) or _runs_in_shell(line[start:stop].replace("|&", "| "))  # a shell named in quotes
        runs = shells[start, stop]
        delimiter = found.group(1) or found.group(2) or found.group(3)
        end = line_index.next(delimiter, index)
        if end is None:
            break
        bodies.append((index, end, runs, not ends))
        index = end + 1
    # `cat <<EOF |` then the body, then `bash`: the pipe goes on after the bodies.
    continued = piped_on and index < len(lines) and _runs_in_shell(_first_pipeline(lines[index]))
    text: set[int] = set()
    for first, last, runs, to_end in bodies:
        if not (runs or (to_end and continued)):
            text.update(range(first, last + 1))
    return text


def _quote_after(text: str, quote: str) -> str:
    """The quote still open after ``text``, read from inside ``quote``: ``'``, ``"``, ``$'``
    (ANSI-C quoting, where a backslash escapes the next character) or none."""
    i = 0
    while i < len(text):
        char = text[i]
        if quote == "$'":
            if char == "\\":
                i += 1
            elif char == "'":
                quote = ""
        elif quote == "'":
            quote = "" if char == "'" else quote
        elif quote == '"':
            if char == "\\":
                i += 1
            elif char == '"':
                quote = ""
        elif char == "\\":
            i += 1
        elif char == "$" and text.startswith("'", i + 1):
            quote = "$'"
            i += 1
        elif char in "'\"":
            quote = char
        elif char == "#" and (i == 0 or text[i - 1] in " \t;&|("):
            break  # a comment
        i += 1
    return quote


class _QuoteBudget:
    """How much more one file may spend reading quoted arguments over several lines."""

    def __init__(self) -> None:
        self.tries = _QUOTE_TRIES


def _quoted_command(lines: list[str], line: str, index: int, budget: _QuoteBudget) -> str | None:
    """``line`` read on with the lines a quote opened in it runs over, or None.

    None when the line reads alone, when the quote does not close within ``_QUOTE_LINES`` lines or
    ``_QUOTE_CHARS`` characters, or when the file's budget is spent. The lines stay commands of
    their own as well: this text is read in addition, so a misread quote can add a command but
    never hide one.
    """
    quote = _quote_after(line, "")
    # Only a line a shell could not read alone (the shell reader knows `"$(...)"` quoting).
    if not quote or budget.tries <= 0 or _shell_segments(line) is not None:
        return None
    budget.tries -= 1
    parts, at, size = [line], index, len(line)
    stop = min(len(lines), index + _QUOTE_LINES)
    while quote and at < stop and size < _QUOTE_CHARS:
        quote = _quote_after(lines[at], quote)
        parts.append(lines[at])
        size += len(lines[at])
        at += 1
    # A quote that runs into a heredoc was most likely misread: the body is not its text.
    if quote or any("<<" in part for part in parts[1:]):
        return None
    while parts[-1].endswith("\\") and at < stop and size < _QUOTE_CHARS:  # then continued
        parts[-1] = parts[-1][:-1] + " " + lines[at]
        size += len(lines[at])
        at += 1
    return "\n".join(parts)


def commands(text: str, name: str, keys: list[str]) -> list[tuple[int, str, bool]]:
    """(first line, text, is a block of flags) for each command line in a file called ``name``.

    The lines of a block under one of the ``keys`` all pass flags to one command, so a newline
    there does not end the command.
    """
    if name == "package.json":
        return _script_lines(text)
    block = re.compile(
        r"^([ \t]*)(?:-[ \t]+)?(?:"
        + "|".join(map(re.escape, keys))
        + r")[ \t]*:[ \t]*[|>][-+0-9]*[ \t]*$"
    )
    lines = text.split("\n")
    shell = name.endswith((".sh", ".bash"))
    budget = _QuoteBudget()
    line_index = _LineIndex(lines)
    out: list[tuple[int, str, bool]] = []
    text_lines: set[int] = set()  # heredoc bodies that are only text
    index = 0
    while index < len(lines):
        start, line = index + 1, lines[index]
        index += 1
        if start - 1 in text_lines or line.lstrip().startswith("#"):
            continue
        # Collected and joined once: adding to a long string line by line gets slow.
        parts = [line]
        while parts[-1].endswith("\\") and index < len(lines):
            parts[-1] = parts[-1][:-1]
            parts.append(lines[index])
            index += 1
        line = " ".join(parts)
        # A quoted argument may run over lines in a script (in YAML and Make lines an apostrophe
        # is often plain text): read on to its end, besides reading each line as before.
        quoted = _quoted_command(lines, line, index, budget) if shell else None
        if quoted is not None:
            out.append((start, quoted, False))
        text_lines |= _heredoc_text(line, lines, index, line_index)
        folded = _FOLDED.match(line)
        if folded:  # YAML joins the lines of a `>` block with spaces; a blank line ends a line
            indent = len(folded.group(1))
            # A key passing flags to the agent (`claude_args: >`) starts each folded line.
            prefix = (
                re.sub(r">[-+0-9]*[ \t]*$", "", line).strip() if keys and block.match(line) else ""
            )
            first = 0
            words: list[str] = []
            while index < len(lines) and (
                not lines[index].strip() or len(lines[index]) - len(lines[index].lstrip()) > indent
            ):
                if lines[index].strip():
                    if not words:
                        first, words = index + 1, [prefix] if prefix else []
                    words.append(lines[index].strip())
                elif words:
                    out.append((first, " ".join(words), False))
                    words = []
                index += 1
            if words:
                out.append((first, " ".join(words), False))
            continue
        opened = block.match(line) if keys else None
        if opened:
            indent = len(opened.group(1))
            parts = [re.sub(r"[|>][-+0-9]*[ \t]*$", "", line)]
            while index < len(lines) and (
                not lines[index].strip() or len(lines[index]) - len(lines[index].lstrip()) > indent
            ):
                parts.append(lines[index])
                index += 1
            line = "\n".join(parts)  # a newline ends a comment, as in a shell
        out.append((start, line, bool(opened)))
    return out


def flag_hits(
    text: str, name: str, programs: list[str], keys: list[str], flags: list[list[str]]
) -> list[tuple[int, str]]:
    """(line, flags as written) for each command running a program with one of the flags."""
    hits: list[tuple[int, str]] = []
    for line, command, block in commands(text, name, keys):
        for segment in _shell_segments(command, newlines=not block) or []:
            start = _start(segment, programs, keys)
            if start is None:
                continue
            after = _arguments(segment[start + 1 :])
            for flag in flags:
                width = len(flag)
                hit = (line, " ".join(flag))
                if hit not in hits and any(
                    after[i : i + width] == flag for i in range(len(after) - width + 1)
                ):
                    hits.append(hit)
    return hits


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _step(lines: list[str], at: int) -> tuple[int, int]:
    """(first, end) line indexes of the YAML list item (workflow step) holding line ``at``.

    Without a list item around it, the mapping that holds the line.
    """
    key_indent = len(lines[at]) - len(lines[at].lstrip(" \t-"))
    start = at
    while start >= 0:
        lead = _INDENT.match(lines[start])
        if lead and lead.group(2) and len(lead.group(1)) < key_indent:
            break
        if lines[start].strip() and _indent(lines[start]) < key_indent:
            start = -1
            break
        start -= 1
    if start < 0:  # a plain mapping: its lines sit at the key's indent or deeper
        start, limit = at, key_indent - 1
        while start > 0 and (not lines[start - 1].strip() or _indent(lines[start - 1]) > limit):
            start -= 1
    else:
        limit = _indent(lines[start])
    end = start + 1
    while end < len(lines):
        body = lines[end]
        if body.strip() and not body.lstrip().startswith("#") and _indent(body) <= limit:
            break
        end += 1
    return start, end


def input_hits(text: str, action: str, name: str, values: list[str]) -> list[int]:
    """Lines setting ``name`` to a list holding one of ``values`` in a step that uses ``action``."""
    lines = text.split("\n")
    uses = re.compile(
        rf"^[ \t]*(?:-[ \t]+)?uses[ \t]*:[ \t]*[\"']?{re.escape(action)}(?:@|[\"' \t]|$)"
    )
    setting = re.compile(rf"^[ \t]*{re.escape(name)}[ \t]*:[ \t]*([^#\n]*)")
    hits: list[int] = []
    for at, line in enumerate(lines):
        if not uses.match(line):
            continue
        start, end = _step(lines, at)
        for index in range(start, end):
            found = setting.match(lines[index])
            if not found:
                continue
            value = found.group(1)
            block = bool(_BLOCK_SCALAR.match(value))
            if block:  # `|` or `>`: the value is the indented lines below
                deeper = _indent(lines[index])
                body = []
                for below in lines[index + 1 : end]:
                    if below.strip() and _indent(below) <= deeper:
                        break
                    body.append(below.strip())
                # As YAML reads it: `|` keeps the line breaks, `>` joins the lines with spaces
                # (a blank line still breaks). Only commas separate entries, as inline.
                folded = value.startswith(">")
                value = "\n".join(body)
                if folded:
                    value = re.sub(r"(?<=[^\n])\n(?=[^\n])", " ", value)
            # Quotes around an inline value are YAML's; in a block scalar they are its text.
            quotes = "" if block else "\"'"
            listed = {part.strip(" \t\r\n" + quotes) for part in value.split(",")}
            if listed & set(values) and index + 1 not in hits:
                hits.append(index + 1)
    return hits
