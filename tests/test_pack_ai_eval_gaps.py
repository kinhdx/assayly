from __future__ import annotations

import os
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest

from assayly.config import RunConfig
from assayly.models import CheckOutcome, FindingStatus, Report, Severity
from assayly.packs.ai import eval_gaps
from assayly.packs.ai.eval_gaps import EvalGapsCheck
from conftest import FakeRunner, run_checks

ALL_GAPS = ["eval/no-evals", "eval/no-golden-dataset", "eval/no-prompt-versioning"]


def _write(target: Path, rel: str, text: str) -> None:
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(config: RunConfig, clock: Iterator[datetime]) -> Report:
    return run_checks(config, clock, FakeRunner(), EvalGapsCheck())


def _rules(report: Report) -> list[str]:
    return sorted(f.rule_id for f in report.findings)


def test_no_llm_sdk_means_no_findings(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "app/main.py", "import requests\nfrom openai_helpers import x\n")
    _write(config.target, "web/index.ts", "import x from 'openai-like'\nimport y from 'aim'\n")

    report = _run(config, clock)

    assert report.findings == []
    assert report.run.checks[0].outcome is CheckOutcome.PASSED


def test_llm_call_without_anything_reports_every_gap_for_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "app/agent.py", '"""Agent."""\n\nfrom openai import OpenAI\n')

    report = _run(config, clock)

    assert _rules(report) == ALL_GAPS
    assert {f.status for f in report.findings} == {FindingStatus.NEEDS_REVIEW}
    severities = {f.rule_id: f.severity for f in report.findings}
    assert severities["eval/no-evals"] is Severity.MEDIUM
    assert severities["eval/no-prompt-versioning"] is Severity.LOW
    for finding in report.findings:
        [where] = finding.locations
        assert (where.path, where.start_line) == ("app/agent.py", 3)


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        ("a.py", "import anthropic\n"),
        ("a.py", "from google import genai\n"),
        ("a.py", "import google.generativeai as genai\n"),
        ("a.py", "from langchain_openai import ChatOpenAI\n"),
        ("a.py", "import litellm\n"),
        ("a.py", "client = boto3.client('bedrock-runtime')\n"),
        ("a.ts", 'import OpenAI from "openai";\n'),
        ("a.ts", "import {\n  Anthropic,\n} from '@anthropic-ai/sdk'\n"),
        ("a.js", "const { generateText } = require('ai')\n"),
        ("a.mjs", "export { openai } from '@ai-sdk/openai'\n"),
        ("a.tsx", "const m = await import('@langchain/core/messages')\n"),
        ("a.ts", "import '@google/genai'\n"),
    ],
)
def test_sdk_imports_are_recognised(
    config: RunConfig, clock: Iterator[datetime], rel: str, text: str
) -> None:
    _write(config.target, rel, text)

    assert "eval/no-evals" in _rules(_run(config, clock))


@pytest.mark.parametrize(
    "text",
    [
        "# import openai\n",
        "x = 'from openai import OpenAI'\n",
        "import openaiclient\n",
    ],
)
def test_commented_or_quoted_python_imports_do_not_count(
    config: RunConfig, clock: Iterator[datetime], text: str
) -> None:
    _write(config.target, "a.py", text)

    assert _run(config, clock).findings == []


def test_complete_setup_has_no_gaps(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "app/agent.py", "from openai import OpenAI\n")
    _write(config.target, "promptfooconfig.yaml", "prompts: [file://prompts/answer.txt]\n")
    _write(config.target, "prompts/answer.txt", "Answer {{question}}\n")
    _write(config.target, "evals/golden.jsonl", '{"input": "q", "expected": "a"}\n')
    _write(
        config.target,
        ".github/workflows/evals.yml",
        "on: pull_request\njobs:\n  eval:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - run: npx promptfoo@0.126.0 eval\n",
    )

    assert _run(config, clock).findings == []


def test_evals_without_a_ci_step_are_reported(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "app/agent.py", "import anthropic\n")
    _write(config.target, "evals/run.py", "from deepeval import assert_test\n")
    _write(config.target, "evals/data/cases.csv", "input,expected\n")
    _write(config.target, "app/prompts.py", "p = langfuse.get_prompt('answer')\n")
    _write(
        config.target, ".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - run: make\n"
    )

    report = _run(config, clock)

    [finding] = report.findings
    assert finding.rule_id == "eval/evals-not-in-ci"
    assert "evals/run.py" in finding.message
    assert ".github/workflows/ci.yml" in finding.message


def test_model_tests_run_by_a_generic_ci_test_step_count_as_evals_in_ci(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "app/agent.py", "import openai\n")
    _write(config.target, "tests/test_agent.py", "import openai\n\ndef test_x(): ...\n")
    _write(config.target, "app/answer.prompt", "---\nmodel: x\n---\nHi\n")
    _write(config.target, "app/data.py", "ds = EvaluationDataset(goldens=[])\n")
    _write(config.target, ".gitlab-ci.yml", "test:\n  script: uv run pytest\n")

    assert _run(config, clock).findings == []


def test_model_tests_without_ci_test_step_are_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "src/agent.test.ts", "import OpenAI from 'openai'\n")
    _write(config.target, ".github/workflows/lint.yaml", "steps:\n  - run: npm run lint\n")

    assert _rules(_run(config, clock)) == [
        "eval/evals-not-in-ci",
        "eval/no-golden-dataset",
        "eval/no-prompt-versioning",
    ]


def test_an_eval_directory_with_only_a_readme_is_not_an_eval_suite(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "eval/README.md", "todo\n")

    assert "eval/no-evals" in _rules(_run(config, clock))


def test_vendored_code_is_ignored(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "node_modules/openai/index.js", "require('openai')\n")
    _write(config.target, ".venv/lib/x.py", "import openai\n")

    assert _run(config, clock).findings == []


def test_locations_are_capped(config: RunConfig, clock: Iterator[datetime]) -> None:
    for i in range(eval_gaps.MAX_LOCATIONS + 5):
        _write(config.target, f"app/m{i:02d}.py", "import openai\n")

    report = _run(config, clock)

    finding = next(f for f in report.findings if f.rule_id == "eval/no-evals")
    assert len(finding.locations) == eval_gaps.MAX_LOCATIONS
    assert f"{eval_gaps.MAX_LOCATIONS + 5} files" in finding.message


def test_oversized_and_unscanned_files_make_the_result_incomplete(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eval_gaps, "MAX_BYTES", 100)
    monkeypatch.setattr(eval_gaps, "MAX_FILES", 2)
    _write(config.target, "a.py", "import openai\n")
    _write(config.target, "b.py", "import openai\n" + "#" * 200)
    _write(config.target, "c.py", "import openai\n")

    report = _run(config, clock)

    incomplete = next(f for f in report.findings if f.rule_id == "eval/scan-incomplete")
    assert "More than 2" in incomplete.message
    assert "b.py" in incomplete.message
    assert incomplete.severity is Severity.INFO


def test_truncated_scan_without_llm_use_still_says_so(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eval_gaps, "MAX_FILES", 1)
    _write(config.target, "a.py", "x = 1\n")
    _write(config.target, "b.py", "import openai\n")

    assert _rules(_run(config, clock)) == ["eval/scan-incomplete"]


def test_hostile_long_lines_are_scanned_quickly(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "a.ts", ("from " * 50_000) + "\n" + ("require( " * 50_000))
    _write(config.target, "b.py", "from langsmith import " + "x, " * 100_000 + "\n")
    _write(config.target, ".github/workflows/x.yml", "inspect " * 100_000)

    started = time.monotonic()
    _run(config, clock)
    assert time.monotonic() - started < 5


@pytest.mark.parametrize(
    "text",
    [
        "import os, openai\n",
        "import json as j, anthropic\n",
        "import dspy\n",
        "from pydantic_ai import Agent\n",
        "rt = session.client(service_name='bedrock-runtime')\n",
    ],
)
def test_more_python_sdk_forms_are_recognised(
    config: RunConfig, clock: Iterator[datetime], text: str
) -> None:
    _write(config.target, "a.py", text)

    assert "eval/no-evals" in _rules(_run(config, clock))


def test_generic_helper_names_do_not_hide_gaps(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "app.py",
        "import openai\n\ndef get_prompt(q):\n    return f'Answer {q}'\n\n"
        "p = get_prompt('x')\nd = create_prompt('y')\nrows = bq.get_dataset('t')\n"
        "c = settings.prompt.get('k')\nclient.evaluate(model)\n",
    )

    assert _rules(_run(config, clock)) == ALL_GAPS


@pytest.mark.parametrize(
    "ci",
    [
        "steps:\n  - run: pip install pytest\n",
        "steps:\n  # - run: npx promptfoo eval\n  - run: make lint\n",
    ],
)
def test_install_and_comment_lines_do_not_count_as_running_evals(
    config: RunConfig, clock: Iterator[datetime], ci: str
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "tests/test_app.py", "import openai\n")
    _write(config.target, ".github/workflows/ci.yml", ci)

    assert "eval/evals-not-in-ci" in _rules(_run(config, clock))


@pytest.mark.parametrize(
    ("rel", "ci"),
    [
        (".travis.yml", "script: make evals\n"),
        (".buildkite/pipeline.yml", "steps:\n  - command: python evals/run.py\n"),
        (".github/workflows/e.yml", "steps:\n  - run: pnpm run eval\n"),
        ("cloudbuild.yaml", "steps:\n  - args: ['npx', 'promptfoo', 'eval']\n"),
    ],
)
def test_eval_commands_in_other_ci_systems_count(
    config: RunConfig, clock: Iterator[datetime], rel: str, ci: str
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "evals/run.py", "from ragas import evaluate\n")
    _write(config.target, rel, ci)

    assert "eval/evals-not-in-ci" not in _rules(_run(config, clock))


def test_third_party_copies_are_ignored(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "vendor/sdk/client.py", "import openai\n")
    _write(config.target, "third_party/x/index.js", "require('openai')\n")

    assert _run(config, clock).findings == []


def test_signals_after_the_read_limit_still_count(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eval_gaps, "MAX_FILES", 1)
    _write(config.target, "a.py", "import openai\n")
    _write(config.target, "z/golden/cases.jsonl", "{}\n")
    _write(config.target, "z/prompts/answer.txt", "Answer\n")
    _write(config.target, "z/zz.py", "x = 1\n")

    rules = _rules(_run(config, clock))

    assert "eval/no-golden-dataset" not in rules
    assert "eval/no-prompt-versioning" not in rules
    assert "eval/scan-incomplete" in rules


def test_byte_budget_makes_the_result_incomplete(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eval_gaps, "MAX_TOTAL_BYTES", 10)
    _write(config.target, "a.py", "import openai\n" + "x = 1\n" * 5)
    _write(config.target, "b.py", "import anthropic\n")

    report = _run(config, clock)

    incomplete = next(f for f in report.findings if f.rule_id == "eval/scan-incomplete")
    assert "the rest were not read" in incomplete.message
    assert [loc.path for loc in report.findings[0].locations] == ["a.py"]


def test_paths_the_report_cannot_hold_are_left_out_of_locations() -> None:
    scan = eval_gaps._Scan(llm_files={"a:b.py": 1, "c\\d.py": 2, "ok.py": 3})

    assert [loc.path for loc in eval_gaps._locations(scan)] == ["ok.py"]


def test_control_characters_in_names_are_not_echoed() -> None:
    assert eval_gaps._sample(["evil\nname.py"]) == ["evil name.py"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX FIFOs")
def test_a_fifo_is_not_read(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "a.py", "import openai\n")
    os.mkfifo(config.target / "pipe.py")

    report = _run(config, clock)

    assert "eval/scan-incomplete" in _rules(report)


def test_unreadable_files_without_llm_use_still_make_the_result_incomplete(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eval_gaps, "MAX_BYTES", 20)
    _write(config.target, "big.py", "import openai\n" + "x = 1\n" * 10)

    assert _rules(_run(config, clock)) == ["eval/scan-incomplete"]


@pytest.mark.parametrize(
    ("rel", "ci"),
    [
        (".github/workflows/t.yml", "steps:\n  - run: pip install -e . && pytest -q\n"),
        (".gitea/workflows/t.yaml", "steps:\n  - run: tox -e py312\n"),
        (".woodpecker/test.yml", "steps:\n  test:\n    commands: [make test]\n"),
        ("Jenkinsfile", "sh 'npm test'\n"),
    ],
)
def test_chained_and_other_test_runners_count(
    config: RunConfig, clock: Iterator[datetime], rel: str, ci: str
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "tests/test_app.py", "import openai\n")
    _write(config.target, rel, ci)

    assert "eval/evals-not-in-ci" not in _rules(_run(config, clock))


@pytest.mark.parametrize(
    "ci",
    [
        "steps:\n  - run: make build # then promptfoo eval later\n",
        "steps:\n  - run: npm install -g promptfoo\n",
        "// sh 'npx promptfoo eval'\nsh 'make'\n",
    ],
)
def test_trailing_comments_and_installs_do_not_count_as_eval_runs(
    config: RunConfig, clock: Iterator[datetime], ci: str
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "promptfooconfig.yaml", "prompts: []\n")
    _write(config.target, "Jenkinsfile", ci)

    assert "eval/evals-not-in-ci" in _rules(_run(config, clock))


def test_vertex_ai_import_from_google_cloud_is_recognised(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "a.py", "from google.cloud import aiplatform\n")

    assert "eval/no-evals" in _rules(_run(config, clock))


def test_repeated_eval_paths_in_ci_are_scanned_quickly(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, ".github/workflows/x.yml", "/eval" * 90_000 + "\n" + "eval/" * 90_000)

    started = time.monotonic()
    _run(config, clock)
    assert time.monotonic() - started < 5


@pytest.mark.parametrize(
    "ci",
    [
        "jobs:\n  e:\n    name: Run promptfoo later\n    steps:\n      - run: make lint\n",
        "env:\n  BRAINTRUST_API_KEY: x\n  PROMPTFOO_DISABLE_TELEMETRY: 1\n",
        "on:\n  push:\n    paths: [evals/cases.yaml]\n",
    ],
)
def test_non_command_ci_lines_do_not_count_as_eval_runs(
    config: RunConfig, clock: Iterator[datetime], ci: str
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "promptfooconfig.yaml", "prompts: []\n")
    _write(config.target, ".github/workflows/ci.yml", ci)

    assert "eval/evals-not-in-ci" in _rules(_run(config, clock))


@pytest.mark.parametrize(
    "ci",
    [
        'steps:\n  - run: npx promptfoo eval --description "add cases"\n',
        "steps:\n  - uses: promptfoo/promptfoo-action@v1\n",
        "steps:\n  - run: |\n      npm ci\n      npx promptfoo eval\n",
    ],
)
def test_eval_commands_count_in_any_command_form(
    config: RunConfig, clock: Iterator[datetime], ci: str
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "promptfooconfig.yaml", "prompts: []\n")
    _write(config.target, ".github/workflows/ci.yml", ci)

    assert "eval/evals-not-in-ci" not in _rules(_run(config, clock))


@pytest.mark.parametrize(
    ("rel", "ci"),
    [
        (".github/workflows/ci.yml", "on:\n  push:\n    paths:\n      - evals/run.py\n"),
        (
            ".gitlab-ci.yml",
            "e:\n  needs:\n    - promptfoo-eval\n  artifacts:\n    paths:\n"
            "      - promptfoo-results.json\n  script: [make lint]\n",
        ),
        (
            ".github/workflows/ci.yml",
            "jobs:\n  e:\n    if: |\n"
            "      contains(github.event.head_commit.message, 'promptfoo')\n"
            "    steps:\n      - run: make\n",
        ),
        (".github/workflows/ci.yml", "jobs:\n  e:\n    env:\n      RUN: npx promptfoo eval\n"),
        ("Jenkinsfile", "stage('promptfoo') {\n  steps { sh 'make' }\n}\n"),
        ("Jenkinsfile", "steps { sh 'npm i -g promptfoo' }\n"),
        (".github/workflows/ci.yml", 'steps:\n  - run: "pip3.12 install promptfoo"\n'),
        ("azure-pipelines.yml", "steps:\n  - bash: yarn global add promptfoo\n"),
    ],
)
def test_ci_text_outside_commands_or_installs_is_not_an_eval_run(
    config: RunConfig, clock: Iterator[datetime], rel: str, ci: str
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "promptfooconfig.yaml", "prompts: []\n")
    _write(config.target, rel, ci)

    assert "eval/evals-not-in-ci" in _rules(_run(config, clock))


@pytest.mark.parametrize(
    ("rel", "ci"),
    [
        ("azure-pipelines.yml", "steps:\n  - bash: npx promptfoo eval\n"),
        (
            ".circleci/config.yml",
            "jobs:\n  e:\n    steps:\n      - run:\n          name: evals\n"
            "          command: npx promptfoo eval\n",
        ),
        ("cloudbuild.yaml", "steps:\n  - name: node\n    args: [npx, promptfoo, eval]\n"),
        ("Jenkinsfile", 'pipeline { steps { sh """\n  npm ci\n  npx promptfoo eval\n""" } }\n'),
        (
            ".github/workflows/ci.yml",
            "x: &cmd npx promptfoo eval\njobs:\n  e:\n    steps:\n      - run: *cmd\n",
        ),
    ],
)
def test_eval_runs_in_every_command_form_count(
    config: RunConfig, clock: Iterator[datetime], rel: str, ci: str
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "promptfooconfig.yaml", "prompts: []\n")
    _write(config.target, rel, ci)

    assert "eval/evals-not-in-ci" not in _rules(_run(config, clock))


def test_unparseable_ci_yaml_makes_the_result_incomplete(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, ".github/workflows/ci.yml", "jobs: [unclosed\n")

    assert "eval/scan-incomplete" in _rules(_run(config, clock))


def test_yaml_alias_bombs_and_unclosed_groovy_strings_stay_fast(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    bomb = "a: &a [x, x, x, x, x, x, x, x, x, x]\n" + "".join(
        f"{c}: &{c} [*{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}]\n"
        for p, c in zip("abcdefgh", "bcdefghi", strict=True)
    )
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, ".github/workflows/ci.yml", bomb + "run: *i\n")
    _write(config.target, "Jenkinsfile", "sh '" * 200_000)

    started = time.monotonic()
    _run(config, clock)
    assert time.monotonic() - started < 5


def test_aliased_argument_lists_are_bounded(config: RunConfig, clock: Iterator[datetime]) -> None:
    long = "y" * 400_000
    items = ", ".join(["*s"] * 100_000)
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "cloudbuild.yaml", f"s: &s {long}\nsteps:\n  - args: [{items}]\n")

    started = time.monotonic()
    _run(config, clock)
    assert time.monotonic() - started < 5


@pytest.mark.parametrize(
    "ci",
    [
        "steps:\n  - entrypoint: pip\n    args: [install, pytest]\n",
        "steps:\n  - args: ['-m', 'pip', 'install', 'promptfoo']\n",
        "steps:\n  - run: apt-get -y install promptfoo-tools\n",
    ],
)
def test_installs_written_as_argument_lists_are_not_runs(
    config: RunConfig, clock: Iterator[datetime], ci: str
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "tests/test_app.py", "import openai\n")
    _write(config.target, "promptfooconfig.yaml", "prompts: []\n")
    _write(config.target, "cloudbuild.yaml", ci)

    assert "eval/evals-not-in-ci" in _rules(_run(config, clock))


@pytest.mark.parametrize(
    ("groovy", "runs"),
    [
        ("load 'vars.sh'\nstage('pytest') { echo 'x' }\nsh 'make'\n", False),
        ("load 'vars.sh'\nsh 'npx promptfoo eval'\n", True),
        ("sh(returnStdout: true, script: 'npx promptfoo eval')\n", True),
        ("sh label: 'evals', script: 'npx promptfoo eval'\n", True),
        ("sh 'rm -rf build/*'\nsh 'npx promptfoo eval'\n", True),
        ('sh "echo \\"start\\" && npx promptfoo eval"\n', True),
    ],
)
def test_jenkins_shell_steps_are_read_precisely(
    config: RunConfig, clock: Iterator[datetime], groovy: str, runs: bool
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "promptfooconfig.yaml", "prompts: []\n")
    _write(config.target, "Jenkinsfile", groovy)

    assert ("eval/evals-not-in-ci" not in _rules(_run(config, clock))) is runs


def test_deeply_nested_ci_yaml_is_incomplete_not_a_crash(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, ".github/workflows/x.yml", "[" * 400_000 + "]" * 400_000)

    assert "eval/scan-incomplete" in _rules(_run(config, clock))


def test_many_mappings_sharing_one_long_alias_hit_the_file_budget(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    lines = "".join("  - {args: [*s]}\n" for _ in range(50_000))
    _write(config.target, "app.py", "import openai\n")
    _write(config.target, "cloudbuild.yaml", f"s: &s {'y' * 9_990}\nsteps:\n{lines}")

    started = time.monotonic()
    rules = _rules(_run(config, clock))
    assert time.monotonic() - started < 10
    assert "eval/scan-incomplete" in rules


def test_commented_js_imports_do_not_count(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "app.py", "import openai\n")
    _write(
        config.target,
        "src/app.test.ts",
        "// import OpenAI from 'openai'\n/* const x = require('openai') */\n"
        "const s = '// not a comment'\n",
    )
    _write(config.target, ".github/workflows/ci.yml", "steps:\n  - run: npm test\n")

    assert "eval/no-evals" in _rules(_run(config, clock))


def test_python_comments_do_not_count_as_registry_calls(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "app.py", "import openai\n# prompt = client.get_prompt('x')\n")

    assert "eval/no-prompt-versioning" in _rules(_run(config, clock))


def test_the_byte_budget_counts_encoded_bytes(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eval_gaps, "MAX_TOTAL_BYTES", 30)
    _write(config.target, "a.py", "import openai\n# " + "\U0001f600" * 5 + "\n")  # 20 bytes
    _write(config.target, "b.py", "import anthropic\n")

    assert "eval/scan-incomplete" in _rules(_run(config, clock))


@pytest.mark.parametrize(
    "text",
    [
        "const p = s.replace(/^\\/*/, '')\nconst c = require('openai')\n",
        "const r = /[/*]/\nimport OpenAI from 'openai'\n",
        "const t = `/* not a comment`\nimport OpenAI from 'openai'\n",
    ],
)
def test_comment_like_text_in_code_never_hides_an_import(
    config: RunConfig, clock: Iterator[datetime], text: str
) -> None:
    _write(config.target, "a.ts", text)

    assert "eval/no-evals" in _rules(_run(config, clock))


def test_comment_line_blanking_is_linear(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "a.ts", "/*" * 400_000 + "\nimport OpenAI from 'openai'\n")
    _write(config.target, "b.py", "#" * 800_000 + "\nimport openai\n")

    started = time.monotonic()
    _run(config, clock)
    assert time.monotonic() - started < 5
