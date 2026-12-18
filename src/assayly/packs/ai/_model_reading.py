"""Model ids in a text, read the same way by ``ai.model-lifecycle`` and its proof tests.

Standard library only: proof tests embed this module. An id counts only as a whole name: not
inside a longer id (``gpt-4`` in ``gpt-4o`` or ``gpt-4-turbo``), not after a dot (an Amazon
Bedrock id such as ``anthropic.claude-...-v1:0``), not before ``@`` (a Vertex AI id such as
``claude-...@20250929``), not after ``azure/`` (an Azure deployment name): those platforms
follow their own schedules. A router prefix (``openai/gpt-4``) is allowed. Ids that are common
words, very short or also used as service names (``o1``, ``ada``, ``davinci``, ``tts-1``) count
only after a model key (``model="o1"``, ``defaultModel: "o1"``, ``--model o1``).
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable

_SHORT_ID = 3
_BEFORE = r"(?<![\w.-])(?<!azure/)"
# Not followed by more of a name (a trailing `.` or `-`, as at the end of a sentence, is fine) or
# by a Vertex AI `@version`.
_AFTER = r"(?![\w.-]*\w|@)"
# `model`, `models`, `model_name`, `defaultModel`, `chatModel`, `MODEL`, `OPENAI_MODEL`: `model`
# or `MODEL` not after a letter or digit, or `Model` after a lower-case one (so `remodel` is not a
# key). One whitespace alternative at a time and a bounded key tail: overlapping runs backtrack
# quadratically on long inputs.
_AFTER_KEY = (
    r"(?-i:(?<![A-Za-z0-9])(?:[Mm]odel|MODEL)|(?<=[a-z0-9])Model)[a-z_]{0,30}[\"']?"
    r"(?:\s*[:=]\s*|\s+)(?:\[\s*)?[\"'`]?"
    # A router prefix (`openai/o3`), but not an Azure deployment.
    r"(?:(?!azure/)[a-z0-9_-]{1,30}/)?"
)


def guarded(model_id: str, keyed: Collection[str] = ()) -> bool:
    """Whether the id counts only after a model key."""
    return len(model_id) <= _SHORT_ID or model_id.isalpha() or model_id in keyed


def id_pattern(
    ids: Iterable[str], alias: str | None = None, keyed: Collection[str] = ()
) -> re.Pattern[str]:
    """A pattern whose only matching group is a listed id or, failing that, an ``alias``.

    ``alias`` must not backtrack (possessive quantifiers): the end of the name is checked after
    it.
    """
    ordered = sorted({i.lower() for i in ids}, key=len, reverse=True)
    keyed = {k.lower() for k in keyed}
    names = "|".join(re.escape(i) for i in ordered if not guarded(i, keyed)) or "(?!)"
    short = "|".join(re.escape(i) for i in ordered if guarded(i, keyed)) or "(?!)"
    parts = [f"{_BEFORE}({names}){_AFTER}"]
    if alias:
        parts.append(f"{_BEFORE}({alias}){_AFTER}")
    parts.append(f"{_AFTER_KEY}({short}){_AFTER}")
    return re.compile("(?i)" + "|".join(parts))


def family_pattern(prefixes: str) -> re.Pattern[str]:
    """Any id of the model families ``prefixes`` names, current or not, read as whole names like
    ``id_pattern``; short ``o`` ids (``o3``) only after a model key. ``prefixes`` must be one
    group of alternatives."""
    name = r"(?:[a-z0-9]|[.-](?=[a-z0-9]))*+"
    return re.compile(f"(?i){_BEFORE}{prefixes}{name}{_AFTER}|{_AFTER_KEY}o[1-9]{name}{_AFTER}")


def model_hits(text: str, pattern: re.Pattern[str]) -> list[tuple[int, str]]:
    """(line, lower-case id) of every match, in order."""
    hits: list[tuple[int, str]] = []
    line, counted = 1, 0
    for match in pattern.finditer(text):
        index = match.lastindex or 1  # one group per alternative: the one that matched
        line += text.count("\n", counted, match.start(index))
        counted = match.start(index)
        hits.append((line, match.group(index).lower()))
    return hits
