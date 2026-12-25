"""Generated hostile files for every check and reader that runs in Python.

The properties are in ``fuzz/harness.py``; this file generates the inputs with Hypothesis. The same
harness runs under Atheris in ``.github/workflows/fuzz.yml``, which looks much longer. The default
profile is small and gives the same inputs on every run; ``--hypothesis-profile=thorough`` draws
new ones, and many more.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

import harness
import pytest
from hypothesis import HealthCheck, Phase, given, settings
from hypothesis import strategies as st

from assayly.checks import Check, CheckContext
from assayly.models import Connector, ConnectorInventory, Finding, Location, Severity
from fake_checks import TOOL


def _pieces(name: str, most: int) -> st.SearchStrategy[bytes]:
    """Text made of the format's own words, with a few characters of any kind between them."""
    word = st.sampled_from(harness.words(name)) | st.text(max_size=3)
    return st.lists(word, max_size=most).map(
        lambda parts: "".join(parts).encode("utf-8", "replace")
    )


def _changed(seed: bytes, name: str) -> st.SearchStrategy[bytes]:
    """A start input with parts cut out, doubled, or replaced by words of its format."""

    def apply(edits: list[tuple[int, int, int, bytes]]) -> bytes:
        data = seed
        for kind, first, length, piece in edits:
            start = first % (len(data) + 1)
            end = min(len(data), start + length)
            if kind == 0:
                data = data[:start] + piece + data[start:]
            elif kind == 1:
                data = data[:start] + data[end:]
            elif kind == 2:
                data = data[:end] + data[start:end] + data[end:]
            else:
                data = data[:start] + piece + data[end:]
        return data

    edit = st.tuples(
        st.integers(0, 3), st.integers(0, 100_000), st.integers(0, 40), _pieces(name, 4)
    )
    return st.lists(edit, min_size=1, max_size=4).map(apply)


def _files(target: str) -> st.SearchStrategy[tuple[str, bytes]]:
    """(file name, content) for a target: changed start inputs, words of the format, any bytes."""
    names = st.sampled_from(sorted(harness.TARGETS[target].names))
    made = names.flatmap(
        lambda name: st.tuples(st.just(name), _pieces(name, 30) | st.binary(max_size=64))
    )
    start = list(harness.seeds(target))
    if not start:
        return made
    changed = st.sampled_from(start).flatmap(
        lambda seed: st.tuples(st.just(seed[0]), _changed(seed[1], seed[0]))
    )
    return changed | made


def _lines(name: str) -> st.SearchStrategy[bytes]:
    """One to three lines of the format's own words: what a reader of lines trips over when a
    line opens something that the lines after it never close."""
    words = [word for word in harness.words(name) if "\n" not in word]
    line = st.lists(st.sampled_from(words), min_size=1, max_size=3).map("".join)
    return st.lists(line, min_size=1, max_size=3).map(
        lambda lines: ("\n".join(lines) + "\n").encode("utf-8")
    )


def _units(target: str) -> st.SearchStrategy[tuple[str, bytes]]:
    """(file name, a short text to repeat) for a target."""
    names = st.sampled_from(sorted(harness.TARGETS[target].names))
    return names.flatmap(lambda name: st.tuples(st.just(name), _lines(name) | _pieces(name, 5)))


TARGETS = sorted(harness.TARGETS)
# A slow text is reported as found: making it smaller would read it hundreds of times more.
_NO_SHRINKING = [Phase.explicit, Phase.reuse, Phase.generate]
# A repeated text takes up to a second to read: few in the everyday run, half the profile's count
# in the thorough one, where the texts differ from week to week.
_REPEATED = max(5, settings().max_examples // 2 - 10)
CHECKS = sorted(name for name in TARGETS if name not in {"lockfiles", "dbt-options"})


@pytest.mark.parametrize("target", TARGETS)
def test_the_start_inputs_are_read(target: str) -> None:
    start = list(harness.seeds(target))
    assert {name for name, _ in start} == set(harness.TARGETS[target].names)
    for name, data in start:
        harness.run(target, name, data)


# Names a check reads without counting them as its input when nothing else in the project makes
# them matter: a CI file with no model call beside it, a requirements file with no manifest.
_NOT_COUNTED = {
    "eval-gaps": {".github/workflows/a.yml", "Jenkinsfile", "prompts/a.prompt"},
    "project-hygiene": {"requirements.txt"},
}


@pytest.mark.parametrize("target", CHECKS)
def test_a_check_counts_the_file_it_is_given_as_its_input(target: str) -> None:
    # Otherwise a generated file would prove nothing about the check.
    counted = set()
    for name, content in harness.seeds(target):
        _result, _findings, _inventories, read = harness.run(target, name, content)
        counted.update(read)
    assert counted == set(harness.TARGETS[target].names) - _NOT_COUNTED.get(target, set())


@pytest.mark.parametrize("target", TARGETS)
@settings(suppress_health_check=list(HealthCheck))
@given(data=st.data())
def test_generated_files_are_read_without_an_error(target: str, data: st.DataObject) -> None:
    name, content = data.draw(_files(target))
    harness.run(target, name, content)


@pytest.mark.parametrize("target", TARGETS)
def test_start_inputs_repeated_are_read_in_linear_time(target: str) -> None:
    for name, content in dict(harness.seeds(target)).items():  # one of each file name
        harness.scaling(target, name, content)


@pytest.mark.parametrize("target", TARGETS)
@settings(max_examples=_REPEATED, phases=_NO_SHRINKING, suppress_health_check=list(HealthCheck))
@given(data=st.data())
def test_generated_text_repeated_is_read_in_linear_time(target: str, data: st.DataObject) -> None:
    name, unit = data.draw(_units(target))
    harness.scaling(target, name, unit)


# (text before, text repeated): brackets that never close, in each format's own spelling.
_NESTING = {
    ".json": [("", "["), ("", '{"a":')],
    ".toml": [("a = ", "["), ("a = ", "{b = ")],
    ".yml": [("a: ", "["), ("a: ", "{a: "), ("", "- ")],
    ".py": [("x = ", "("), ("x = ", "["), ("x = ", "-"), ("x = 1", " + 1")],
    ".sql": [("select ", "("), ("", "/*")],
    ".sh": [("x=", "$("), ("x=", "${a:-"), ("", "( ")],
}
_NESTING |= {".jsonc": _NESTING[".json"], ".lock": _NESTING[".toml"], ".yaml": _NESTING[".yml"]}
_NESTING |= {".js": _NESTING[".py"], "": _NESTING[".sh"], ".txt": _NESTING[".sh"]}


@pytest.mark.parametrize("target", TARGETS)
def test_brackets_that_never_close_are_read_without_an_error(target: str) -> None:
    for name in harness.TARGETS[target].names:
        suffix = Path(name.rsplit("/", 1)[-1]).suffix
        for before, repeated in [*_NESTING.get(suffix, _NESTING[""]), *_NESTING[".json"]]:
            harness.run(target, name, (before + repeated * 3_000).encode())


# (text before, text after) a number of more digits than Python converts (4,300).
_NUMBERS = {
    ".json": [("", ""), ('{"a": ', "}"), ("[", "]")],
    ".toml": [("a = ", "\n"), ("[a]\nb = [", "]\n")],
    ".yml": [("", ""), ("a: ", "\n"), ("- ", "\n"), ("a: 0x", "\n"), ("a: [", "]\n")],
    "": [("", "\n"), ("x = ", "\n"), ("timeout ", "\n")],
}
_NUMBERS[".yaml"] = _NUMBERS[".yml"]


@pytest.mark.parametrize("target", TARGETS)
def test_a_number_too_long_to_convert_is_read_without_an_error(target: str) -> None:
    for name in harness.TARGETS[target].names:
        suffix = Path(name.rsplit("/", 1)[-1]).suffix
        for before, after in [*_NUMBERS.get(suffix, _NUMBERS[""]), *_NUMBERS[".json"]]:
            harness.run(target, name, (before + "1" * 5_000 + after).encode())


def test_fuzzer_input_names_the_file() -> None:
    for target in TARGETS:
        names = list(harness.TARGETS[target].names)
        for name in names:
            data = harness.to_bytes(target, name, b"text")
            assert harness.from_bytes(target, data) == (name, b"text")
        assert harness.from_bytes(target, b"") == (names[0], b"")
        assert harness.from_bytes(target, b"\xff") == (names[255 % len(names)], b"")
        for repeated in (False, True):
            harness.one_input(target, b"", repeated)


def test_the_corpus_holds_every_start_input(tmp_path: Path) -> None:
    count = harness.write_corpus("gitlab-ci", tmp_path / "corpus")
    files = sorted((tmp_path / "corpus").iterdir())
    start = list(harness.seeds("gitlab-ci"))
    assert count == len(files) == len(start) > 0
    assert [harness.from_bytes("gitlab-ci", file.read_bytes()) for file in files] == start


def test_the_dictionary_is_one_quoted_word_a_line(tmp_path: Path) -> None:
    count = harness.write_dictionary("agent-config", tmp_path / "words.dict")
    lines = (tmp_path / "words.dict").read_text(encoding="ascii").splitlines()
    assert count == len(lines) > 40
    assert all(re.fullmatch(r'"(?:[^"\\\x00-\x1f]|\\x[0-9A-F]{2})+"', line) for line in lines)
    assert {'"\\x22"', '"\\x5C\\x0A"', '"cat <<EOF"', '"\\xE2\\x80\\xA8"'} <= set(lines)


# --- the harness finds what it is there to find ------------------------------------------------


class _Trial(Check):
    """Does what the first line of ``a.txt`` says."""

    id = "test.trial"
    title = "Trial"
    calls = 0

    def run(self, ctx: CheckContext) -> list[Finding]:
        text = (ctx.target / "a.txt").read_text(encoding="utf-8")
        type(self).calls += 1
        if text.startswith("raise"):
            raise KeyError("planted")
        if text.startswith("differ") and type(self).calls % 2:
            return []
        path, line = ("b.txt", 1) if text.startswith("elsewhere") else ("a.txt", 3)
        where = Location(path=path, start_line=line, end_line=line)
        if text.startswith("end only"):
            where = Location(path="a.txt", end_line=9)
        if text.startswith("inventory"):
            connector = Connector(
                client="c", name="n", config=Location(path="a.txt", start_line=9), transport="stdio"
            )
            ctx.add_inventory(
                ConnectorInventory(
                    tenant_id=ctx.tenant_id,
                    run_id=ctx.run_id,
                    check_id=ctx.check_id,
                    catalog_version="test",
                    connectors=[connector],
                )
            )
            return []
        return [
            ctx.finding(
                rule_id="trial",
                title="Trial",
                message="Planted",
                severity=Severity.LOW,
                tool=TOOL,
                locations=[where],
                evidence=[ctx.evidence("line", location=where, snippet="x")],
                remediation="None.",
            )
        ]


@pytest.fixture
def trial(monkeypatch: pytest.MonkeyPatch) -> str:
    target = harness.Target(harness.check_target("test.trial", _Trial()), {"a.txt": ""}, {})
    monkeypatch.setitem(harness.TARGETS, "trial", target)
    return "trial"


def test_a_sound_reading_passes(trial: str) -> None:
    harness.run(trial, "a.txt", b"fine\n\n\n")


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"raise", "ended with an error: KeyError"),
        (b"elsewhere\n", "location 'b.txt' is not in the project"),
        (b"short\n", "lines 3-3 of 'a.txt', which has 2"),
        (b"end only\n\n\n", "lines 9-9 of 'a.txt', which has 4"),
        (b"inventory\n\n\n", "inventory: lines 9-9 of 'a.txt', which has 4"),
        (b"differ\n\n\n", "two readings of the same file differ"),
    ],
)
def test_a_planted_fault_is_reported(trial: str, content: bytes, message: str) -> None:
    with pytest.raises(harness.Failure, match=message):
        harness.run(trial, "a.txt", content)
    with pytest.raises(harness.Failure):
        harness.one_input(trial, harness.to_bytes(trial, "a.txt", content))


@pytest.mark.parametrize(("power", "found"), [(1, False), (2, True)])
def test_a_planted_stall_is_reported(
    monkeypatch: pytest.MonkeyPatch, power: int, found: bool
) -> None:
    def read(_root: Path, _name: str, data: bytes) -> Any:
        time.sleep(0.02 * (len(data) / 2_000) ** power)

    monkeypatch.setitem(harness.TARGETS, "slow", harness.Target(read, {"a.txt": ""}, {}))
    monkeypatch.setattr(harness, "SMALL_BYTES", 2_000)
    monkeypatch.setattr(harness, "SLACK_SECONDS", 0.05)
    if found:
        with pytest.raises(harness.Failure, match="8000 bytes took"):
            harness.one_input("slow", harness.to_bytes("slow", "a.txt", b"ab"), repeated=True)
    else:
        harness.one_input("slow", harness.to_bytes("slow", "a.txt", b"ab"), repeated=True)
