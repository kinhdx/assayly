from __future__ import annotations

import os
import time
from collections.abc import Iterator
from datetime import date, datetime
from pathlib import Path

import pytest

from assayly.checks import CheckContext, declared_rules
from assayly.config import RunConfig
from assayly.models import FindingStatus, Report, Severity
from assayly.packs.ai._model_reading import id_pattern, model_hits
from assayly.packs.ai.automations import load_prices
from assayly.packs.ai.model_lifecycle import ModelLifecycleCheck, in_scope, load_lifecycle
from assayly.proofs import render
from assayly.proofs.run import Outcome, run_proofs
from assayly.runner import LocalRunner
from conftest import FakeRunner, run_checks

CONFIRMED, REVIEW = FindingStatus.CONFIRMED, FindingStatus.NEEDS_REVIEW
RUNNER = LocalRunner(env=dict(os.environ))


def _write(target: Path, rel: str, text: str) -> None:
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(config: RunConfig, clock: Iterator[datetime]) -> Report:
    return run_checks(config, clock, FakeRunner(), ModelLifecycleCheck())


def _found(report: Report) -> list[tuple[str, str, int | None, str | None]]:
    return sorted(
        (f.rule_id, f.locations[0].path, f.locations[0].start_line, f.evidence[0].snippet)
        for f in report.findings
    )


def _ids(text: str) -> list[str]:
    return [i for _, i in model_hits(text, load_lifecycle().pattern)]


ASSISTANT = """\
const models = {
  answer: "claude-sonnet-4-5-20250929",
  draft: "claude-opus-4-5",
  classify: "gemini-flash-latest",
  embed: "gemini-2.5-flash",
  again: "claude-sonnet-4-5-20250929",
};
"""


def test_each_status_is_reported_once_per_file_and_id(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "server/assistant.js", ASSISTANT)
    report = _run(config, clock)
    assert _found(report) == [
        ("model-deprecated", "server/assistant.js", 3, "claude-opus-4-5"),
        ("model-floating-alias", "server/assistant.js", 4, "gemini-flash-latest"),
        ("model-redirected", "server/assistant.js", 5, "gemini-2.5-flash"),
        ("model-retired", "server/assistant.js", 2, "claude-sonnet-4-5-20250929"),
    ]
    assert {f.status for f in report.findings} == {CONFIRMED}
    by_rule = {f.rule_id: f for f in report.findings}
    retired = by_rule["model-retired"]
    assert retired.severity is Severity.HIGH
    assert "shut down on 2026-11-30" in retired.message
    assert "claude-sonnet-5-6" in retired.message
    assert "1 more line" in retired.message
    assert "platform.claude.com" in retired.evidence[0].description
    assert {c.id for c in retired.classifications} == {"CWE-1104", "LLM03:2025"}
    assert "2027-01-22" in by_rule["model-deprecated"].message
    assert "see" not in by_rule["model-floating-alias"].evidence[0].description.split(";")[0]
    assert "aistudio.google.com" in by_rule["model-floating-alias"].evidence[0].description
    assert "gemini-3.5-flash-lite" in by_rule["model-redirected"].message
    assert by_rule["model-floating-alias"].severity is Severity.LOW


def test_a_replacement_that_was_shut_down_too_points_to_its_successor(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "a.py", 'model = "o1-mini"\nb = "gpt-4o-mini-realtime-preview"\n')
    _write(config.target, "b.py", 'm = "claude-opus-4-5"\nn = "claude-3-opus-latest"\n')
    messages = sorted(f.message for f in _run(config, clock).findings)
    assert any(
        "OpenAI recommended o4-mini, since shut down too; its successor is gpt-5.6-terra" in m
        for m in messages
    ), messages
    assert any("OpenAI recommends gpt-realtime-mini (itself deprecated)" in m for m in messages)
    assert any("Anthropic recommends claude-opus-5-6." in m for m in messages)
    alias = next(m for m in messages if "claude-3-opus-latest" in m)
    assert "alias" in alias  # an alias the page does not list is reported as an alias only


def test_google_dates_are_earliest_shutdown_dates(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "app.py", 'MODEL = "gemini-2.0-flash-001"\nOLD = "gemini-2.0-flash"\n')
    report = _run(config, clock)
    messages = {f.rule_id: f.message for f in report.findings}
    assert "Google gives 2026-06-01 as the earliest shutdown date" in messages["model-deprecated"]
    assert "(listed among previous models)" in messages["model-retired"]


def test_google_ids_after_their_shutdown_date(config: RunConfig, clock: Iterator[datetime]) -> None:
    # One id is served with another model from that day, the other fails with no replacement.
    _write(config.target, "app.py", 'MODEL = "gemini-4-argon"\nMUSIC = "lyria-realtime-exp"\n')
    report = _run(config, clock)
    messages = {f.rule_id: f.message for f in report.findings}
    assert set(messages) == {"model-redirected", "model-retired"}
    assert "Google now serves with gemini-4-carbon" in messages["model-redirected"]
    assert messages["model-retired"].endswith("shut down on 2026-12-15: calls to it fail.")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Whole names only: a longer id, a dot or a version suffix is another model.
        ('model="gpt-4o"', ["gpt-4o"]),
        ('model="claude-opus-4-1"', []),  # the page lists the dated snapshot, not the bare id
        ('model="claude-opus-4-1-20250805"', ["claude-opus-4-1-20250805"]),
        ('model="gpt-4o-2024-08-06"', ["gpt-4o-2024-08-06"]),
        ('model="gpt-4o-2099-01-01"', []),  # a snapshot the page does not list
        ('"gpt-4-turbo"', ["gpt-4-turbo"]),
        ('"gpt-4"', ["gpt-4"]),
        ('"gpt-4.1"', ["gpt-4.1"]),
        ('"claude-opus-5-6"', []),
        ('"gemini-3.1-flash-lite"', []),  # active, with a planned date only
        ('"gpt-5.5"', []),
        ('"gpt-5-mini"', ["gpt-5-mini"]),
        ('"gpt-5"', ["gpt-5"]),
        ("We moved to gpt-5.", ["gpt-5"]),  # end of a sentence
        ('"openai/gpt-3.5-turbo"', ["gpt-3.5-turbo"]),  # a router's provider prefix
        ('"anthropic.claude-3-opus-20240229-v1:0"', []),  # Bedrock: its own schedule
        ('"claude-3-opus@20240229"', []),  # Vertex AI: its own schedule
        ('"us.anthropic.claude-3-opus-20240229"', []),  # after a dot: part of another name
        ('model="claude-sonnet-4-5@20250929"', []),  # Vertex AI, though claude-sonnet-4-5 is listed
        ('"vertex_ai/claude-opus-4-5@20251101"', []),
        ('model="azure/gpt-4"', []),  # an Azure deployment name
        ('"ft:gpt-3.5-turbo-0125:acme::x1"', ["gpt-3.5-turbo-0125"]),  # follows its base model
        ('"claude-3-opus-20240229"', ["claude-3-opus-20240229"]),
        ('"CLAUDE-3-OPUS-20240229"', ["claude-3-opus-20240229"]),
        ('"gemini-embedding-001"', []),  # current; `embedding-001` is a different, old id
        ('"embedding-001"', ["embedding-001"]),
        # Short or word-like ids only after a model key.
        ("o1 = ozone level", []),
        ('model="o1"', ["o1"]),
        ("--model o3 --fast", ["o3"]),
        ('"model": "davinci"', ["davinci"]),
        ('defaultModel: "o1"', ["o1"]),
        ('chatModel = "o3"', ["o3"]),
        ('models: ["o3", "o1"]', ["o3"]),  # only the first item of a list
        ("remodel o1", []),
        ('MODEL="o3"', ["o3"]),
        ("OPENAI_MODEL=o3", ["o3"]),
        ('MODEL_NAME="tts-1"', ["tts-1"]),
        ("REMODEL=o1", []),
        ('model="openai/o3"', ["o3"]),
        ('model="openai/tts-1"', ["tts-1"]),
        ('model="azure/o3"', []),
        # Ids that are also service or container names count only after a model key.
        ("image: sora-2", []),
        ("name: tts-1", []),
        ('model="tts-1"', ["tts-1"]),
        ('"model": "whisper-1"', ["whisper-1"]),
        ("Leonardo da Vinci, Marie Curie and Ada Lovelace", []),
        ('"o1-mini"', ["o1-mini"]),
        # Floating aliases; a listed id wins over the alias pattern.
        ('"gemini-flash-latest"', ["gemini-flash-latest"]),
        ('"claude-3-5-sonnet-latest"', ["claude-3-5-sonnet-latest"]),
        ('"chatgpt-4o-latest"', ["chatgpt-4o-latest"]),
        ('"gemini-pro-latest"', ["gemini-pro-latest"]),
        ('"o3-mini-latest"', ["o3-mini-latest"]),
        ("We pin gpt-5-chat-latest.", ["gpt-5-chat-latest"]),
        ('"mistral-large-latest"', []),  # no provider page read for it
        ("image: ghcr.io/acme/gpt-proxy-latest", []),  # not a model
        ("name: codex-runner-latest", []),
        ('"gemini-flash-latest_v2"', []),
        ('"latest"', []),
    ],
)
def test_ids_are_matched_as_whole_names(text: str, expected: list[str]) -> None:
    assert _ids(text) == expected


def test_matching_takes_linear_time() -> None:
    pattern = load_lifecycle().pattern
    texts = (
        "model_" * 40_000,
        "gpt-" * 40_000,
        "model = " * 40_000,
        "-latest" * 40_000,
        "gpt-1" + "-latest" * 40_000 + "x",
        "gemini-pro" + ".latest-latest" * 40_000 + "_",
        "chatModel" * 40_000,
    )
    for text in texts:
        started = time.perf_counter()
        model_hits(text, pattern)
        assert time.perf_counter() - started < 2


@pytest.mark.parametrize(
    ("rel", "expected"),
    [
        ("src/app.py", True),
        ("server/assistant.js", True),
        (".github/workflows/ci.yml", True),
        (".env", True),
        (".env.production", True),
        ("Dockerfile", True),
        ("config/settings.toml", True),
        ("tests/test_app.py", False),
        ("src/app.test.ts", False),
        ("src/app.spec.js", False),
        ("pkg/app_test.go", False),
        ("docs/models.md", False),
        ("README.md", False),
        ("examples/chat.py", False),
        ("package-lock.json", False),
        ("web/app.min.js", False),
        ("notebook.ipynb", False),
        ("vendor/github.com/acme/openai/models.go", False),
        ("third_party/sdk/models.py", False),
        ("src/Test_app.py", False),
        ("Conftest.py", False),
        ("deploy/Dockerfile.prod", True),
    ],
)
def test_scope_is_shipped_code_and_configuration(rel: str, expected: bool) -> None:
    assert in_scope(rel, load_lifecycle().scope) is expected


def test_files_out_of_scope_and_current_models_give_nothing(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "tests/test_models.py", 'MODEL = "claude-3-opus-20240229"\n')
    _write(config.target, "docs/migration.md", "We left gpt-3.5-turbo behind.\n")
    _write(config.target, "app.py", 'MODEL = "claude-opus-5-5"\nFAST = "gpt-6-luna"\n')
    assert _run(config, clock).findings == []


def test_unreadable_files_are_a_coverage_gap(config: RunConfig, clock: Iterator[datetime]) -> None:
    (config.target / "big.json").write_bytes(b"[" + b" " * 1_000_001 + b"]")
    (config.target / "latin.py").write_bytes(b'M = "gpt-4" # caf\xe9\n')
    report = _run(config, clock)
    assert [(f.rule_id, f.status) for f in report.findings] == [
        ("model-lifecycle-incomplete", REVIEW)
    ]
    assert "2 file(s)" in report.findings[0].message


# --- catalog ----------------------------------------------------------------------------------


def test_catalog_is_consistent_with_its_read_date() -> None:
    lifecycle = load_lifecycle()
    read = date.fromisoformat(lifecycle.read)
    for model_id, entry in lifecycle.entries.items():
        assert entry.provider in lifecycle.sources, model_id
        assert entry.status in {"retired", "redirected", "deprecated"}, model_id
        assert (entry.status == "redirected") == bool(entry.served_by), model_id
        assert model_id == model_id.strip().lower() and " " not in model_id
        if entry.shutdown is None:
            # Only Google retires without a date in the table, and only Anthropic's Mythos
            # preview is deprecated without one.
            assert entry.provider == "google" or entry.status == "deprecated", model_id
            continue
        shutdown = date.fromisoformat(entry.shutdown)
        if entry.status == "retired":
            assert shutdown <= read, model_id
        elif entry.provider != "google":  # Google's dates are the earliest possible
            assert shutdown > read, model_id
    for entry in set(lifecycle.entries.values()):
        named, current = lifecycle.successor(entry)
        # Every chain of shut-down replacements ends at a model that still answers.
        assert (current is None) == (named is None), entry
        if current:
            following = lifecycle.entries.get(current.lower())
            assert following is None or following.status != "retired", entry
    assert lifecycle.keyed <= set(lifecycle.entries), lifecycle.keyed - set(lifecycle.entries)


def test_catalog_rules_are_mapped_and_the_price_table_is_unchanged() -> None:
    mapped = {r.match for r in declared_rules("assayly.packs.ai", "ai.model-lifecycle")[0]}
    assert mapped == {
        "model-lifecycle-incomplete",
        "model-retired",
        "model-redirected",
        "model-deprecated",
        "model-floating-alias",
    }
    prices = load_prices()
    assert prices.version == "2026-12-25"
    assert "claude-3-opus-20240229" not in prices.models


def test_no_listed_id_is_hidden_by_another() -> None:
    lifecycle = load_lifecycle()
    for model_id in lifecycle.entries:
        assert _ids(f'model = "{model_id}"') == [model_id], model_id


# --- proof tests ----------------------------------------------------------------------------------


def _proof_sources(config: RunConfig) -> dict[str, str]:
    ctx = CheckContext(
        config=config, runner=RUNNER, tenant_id="t1", run_id="run-1", check_id="ai.model-lifecycle"
    )
    ModelLifecycleCheck().run(ctx)
    return {f"proof-{i:03d}.py": render(spec) for i, spec in enumerate(ctx.proofs, start=1)}


def test_proofs_fail_while_present_and_pass_once_fixed(config: RunConfig) -> None:
    _write(config.target, "server/assistant.js", ASSISTANT)
    _write(config.target, "jobs/run.py", 'model = "o1"\nvoice = dict(model="tts-1")\n')
    sources = _proof_sources(config)
    assert len(sources) == 6

    before = run_proofs(sources, config.target, RUNNER, 60)
    assert set(before.values()) == {Outcome.FAILED}, before

    _write(config.target, "server/assistant.js", 'const m = "claude-sonnet-5-5";\n')
    (config.target / "jobs/run.py").unlink()
    after = run_proofs(sources, config.target, RUNNER, 60)
    assert set(after.values()) == {Outcome.PASSED}, after
    assert _proof_sources(config) == {}


def test_proof_reads_ids_as_the_check_does() -> None:
    # One id alone matches exactly where it matches among all listed ids.
    lifecycle = load_lifecycle()
    text = (
        'a = "gpt-4-turbo"\nb = "gpt-4"\nc = "gpt-4o"\nmodel = "o1"\nd = "o1-preview"\n'
        'e = "tts-1"\nmodel = "tts-1-hd"\n'
    )
    together = model_hits(text, lifecycle.pattern)
    alone = sorted(
        h
        for i in lifecycle.entries
        for h in model_hits(text, id_pattern([i], keyed=[i] if i in lifecycle.keyed else []))
    )
    assert sorted(together) == alone
