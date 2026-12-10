"""Stable identities of findings across runs: SARIF ``partialFingerprints`` and CI baselines.

A fingerprint is computed from a finding, never stored, so any ``findings.json`` (an older run, a
baseline) yields the same fingerprints as when it was written.

The baseline gate treats a finding as known when its fingerprint is in the baseline, so two
different findings must never share one. When in doubt the fingerprint holds more: a finding then
reads as new (the gate fails and someone looks), never as known.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence

from assayly.models import REVIEW_RULE_SUFFIX, Finding, FindingStatus

# The SARIF partialFingerprints key; the version changes if the scheme does.
FINGERPRINT_KEY = "assaylyFinding/v1"
# "line 12" in a text; "app.py:12" is matched per finding, with the finding's own paths.
_LINE_WORD = re.compile(r"\bline \d+")


def fingerprints(findings: Sequence[Finding]) -> dict[str, str]:
    """Finding id -> fingerprint.

    Built from the check, the rule (a finding for review differs from a confirmed one), the
    severity, the path of the first location, and what the finding says: title, message, evidence
    descriptions and snippets, whitespace collapsed. With a snippet, line numbers (and
    "path:N" or "line N" in the texts, never in the code) are left out, so code that moves
    within a file keeps its fingerprint. Without one (secret values are never kept, and some
    checks have no code to show) the line is part of it, since the texts alone may not tell two
    findings apart. Findings that still share all of this are numbered in the order of their
    lines.

    Secret findings name the variable or key the value is assigned to when it can be read (never
    the value), so a new secret under another name on the line of a removed one reads as new.
    Known limit: two findings without a snippet whose texts are the same (a secret of the same
    rule, file and name, or with no readable name) differ only by their line, so a new one that
    lands on the line of a removed one reads as known.
    """
    groups: dict[str, list[tuple[int, str]]] = {}
    for finding in findings:
        groups.setdefault(_base(finding), []).append((_line(finding), finding.id))
    result: dict[str, str] = {}
    for base, members in groups.items():
        for index, (_, finding_id) in enumerate(sorted(members)):
            result[finding_id] = hashlib.sha256(f"{base}\0{index}".encode()).hexdigest()
    return result


def _base(finding: Finding) -> str:
    rule = finding.rule_id
    if finding.status is not FindingStatus.CONFIRMED:
        rule += REVIEW_RULE_SUFFIX
    texts = [finding.title, finding.message, *(e.description for e in finding.evidence)]
    snippets = [e.snippet for e in finding.evidence if e.snippet]
    parts = [finding.check_id, rule, finding.severity.value, _path(finding)]
    if snippets:
        # Line references go with the line: from the texts, never from the code itself.
        paths = {loc.path for loc in finding.locations}
        paths |= {e.location.path for e in finding.evidence if e.location}
        references = [re.escape(path) + r":\d+" for path in sorted(paths, key=len, reverse=True)]
        pattern = re.compile("|".join([*references, _LINE_WORD.pattern]))
        texts = [pattern.sub("", text) for text in texts]
    else:
        parts.append(str(_line(finding)))
    parts += [" ".join(text.split()) for text in [*texts, *snippets]]
    return "\0".join(parts)


def _path(finding: Finding) -> str:
    if finding.locations:
        return finding.locations[0].path
    return next((e.location.path for e in finding.evidence if e.location), "")


def _line(finding: Finding) -> int:
    located = finding.locations or [e.location for e in finding.evidence if e.location]
    return next((loc.start_line for loc in located if loc.start_line is not None), 0)
