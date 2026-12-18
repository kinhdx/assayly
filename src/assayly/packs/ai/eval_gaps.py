"""Evaluation gaps: code that calls an LLM without evals, versioned prompts, datasets or CI runs.

Everything is a static presence check over the target's files, so every finding is for review: an
eval suite can live in another repository, and a file that looks like a dataset may not be one.
Signals come from the vendors' documentation (read 2026-12-01): promptfoo, DeepEval, Ragas, OpenAI
Evals, Braintrust, LangSmith, Inspect AI, TruLens, Giskard, Langfuse, Phoenix, MLflow, Dotprompt and
Prompty. Directory names such as ``evals/`` or ``golden/`` are common conventions, not standards.
"""

from __future__ import annotations

import re
import stat
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import ClassVar

import yaml
from pydantic import ValidationError

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.ai._mcp_sources import MAX_BYTES
from assayly.packs.app._tools import iter_files

TOOL = ToolInfo(name="assayly", version=__version__)

MAX_FILES = 20_000  # source and CI files read per run; the rest make the result incomplete
MAX_TOTAL_BYTES = 200_000_000  # bytes read per run, so a huge target cannot stall the audit
MAX_LOCATIONS = 10  # files listed in one finding

_PY = frozenset({".py"})
_JS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})
_CI_NAMES = frozenset(
    {
        ".gitlab-ci.yml",
        "azure-pipelines.yml",
        "bitbucket-pipelines.yml",
        "Jenkinsfile",
        ".travis.yml",
        ".drone.yml",
        "cloudbuild.yaml",
        "cloudbuild.yml",
        "azure-pipelines.yaml",
        ".woodpecker.yml",
        ".woodpecker.yaml",
    }
)
_CI_DIRS = frozenset(
    {
        (".github", "workflows"),
        (".gitea", "workflows"),
        (".forgejo", "workflows"),
        (".buildkite", "pipelines"),
        (".gitlab", "ci"),
    }
)
# Copies of third-party code, skipped on top of the shared vendored directories.
_SKIPPED_DIRS = frozenset({"vendor", "third_party", ".tox", ".nox"})
_DATA_SUFFIXES = frozenset({".jsonl", ".csv", ".json", ".yaml", ".yml", ".parquet"})
_EVAL_DIRS = frozenset({"evals", "eval", "evaluation", "evaluations"})
_DATASET_DIRS = frozenset({"golden", "goldens", "datasets", "dataset", "golden_data"})
_PROMPT_DIRS = frozenset({"prompts", "prompt"})
_PROMPT_SUFFIXES = frozenset({".prompt", ".prompty", ".poml"})
_PROMPTFOO_CONFIG = re.compile(r"promptfooconfig\.(?:ya?ml|json|[cm]?[jt]s)|redteam\.ya?ml")

# Imports of LLM SDKs. Python: a module named in an import statement. JS/TS: the package in an
# import, export ... from, require() or import() with a literal specifier.
_PY_MODULES = (
    r"openai|anthropic|google\.genai|google\.generativeai|google\.cloud\.aiplatform|vertexai|"
    r"langchain\w*|litellm|mistralai|cohere|llama_index|groq|together|ollama|dspy|pydantic_ai|"
    r"instructor|replicate|huggingface_hub|azure\.ai\.inference"
)
_PY_LLM = re.compile(
    rf"^[ \t]*from[ \t]+({_PY_MODULES})\b"
    # import a, b as c, openai: the module may follow other names on the same line.
    rf"|^[ \t]*import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*({_PY_MODULES})\b",
    re.MULTILINE,
)
_PY_GOOGLE = re.compile(
    r"^[ \t]*from[ \t]+google(?:\.cloud)?[ \t]+import[ \t]"
    r"[^\n]*\b(?:genai|generativeai|aiplatform)\b",
    re.MULTILINE,
)
_PY_BEDROCK = re.compile(r"""client\([ \t]*(?:service_name[ \t]*=[ \t]*)?["']bedrock-runtime["']""")
_JS_PACKAGES = (
    r"openai|@anthropic-ai/sdk|@google/genai|@google/generative-ai|ai|@ai-sdk/[\w.-]+|"
    r"langchain|@langchain/[\w.-]+|@mistralai/mistralai|cohere-ai|groq-sdk|ollama|llamaindex|"
    r"@aws-sdk/client-bedrock-runtime|@azure/openai|@huggingface/inference|replicate"
)
_JS_LLM = re.compile(
    rf"""(?:(?:^|[\s;}}])from[ \t]*|\brequire\([ \t]*|\bimport\([ \t]*|^[ \t]*import[ \t]+)"""
    rf"""["']({_JS_PACKAGES})(?:/[\w./-]*)?["']""",
    re.MULTILINE,
)

# Eval frameworks and eval runs in code.
_PY_EVAL = re.compile(
    r"^[ \t]*(?:from|import)[ \t]+(deepeval|ragas|inspect_ai|braintrust|autoevals|trulens\w*|"
    r"giskard|phoenix\.evals|mlflow\.genai|promptfoo)\b"
    r"|\blangsmith\.a?evaluate\(|^[ \t]*from[ \t]+langsmith(?:\.evaluation)?[ \t]+"
    r"import[ \t][^\n]*\ba?evaluate\b|\bmlflow\.evaluate\(|\.run_experiment\(",
    re.MULTILINE,
)
_JS_EVAL = re.compile(
    r"""(?:(?:^|[\s;}])from[ \t]*|\brequire\([ \t]*|\bimport\([ \t]*)["'](braintrust|autoevals|"""
    r"""langsmith/evaluation|deepeval[\w/-]*|@arizeai/phoenix-evals|promptfoo|evalite)["']""",
    re.MULTILINE,
)
# Prompts loaded from a registry instead of being written inline. Method calls only (a client's
# ``.get_prompt(``), since bare helpers named like this often build prompts inline.
_PROMPT_REGISTRY = re.compile(
    r"\.(?:get_prompt|pull_prompt|load_prompt|register_prompt)\(|\bhub\.pull\("
    r"|\blangfuse\.prompt\.get\(|\bdefinePrompt\(|\bprompty\.(?:load|prepare|execute|invoke)\("
)
# Datasets built for evaluation in code (generic names such as get_dataset are other libraries').
_DATASET_CODE = re.compile(r"\b(?:EvaluationDataset|Golden|init_dataset)\(")
# CI commands that run an eval tool or an eval script, matched per command (see _ci_commands).
_CI_EVAL = re.compile(
    r"\bpromptfoo\b|\bdeepeval[ \t]+test\b|\binspect[ \t]+eval\b|\bbraintrust[ \t]+eval\b"
    r"|braintrustdata/eval-action|\bbt[ \t]+eval\b|langfuse/experiment-action|\boaieval\b"
    r"|\bragas\b|\bevalite\b"
    r"|\b(?:make|just|task|npm[ \t]+run|pnpm(?:[ \t]+run)?|yarn|bun[ \t]+run)[ \t]+evals?\b"
    # A script path such as evals/run.py. The look-behind allows one start per path, so a line
    # of repeated "/eval" stays linear.
    r"|(?<![\w./-])(?:\./)?evals?/[\w./-]*\.(?:py|[cm]?[jt]s|ya?ml)\b",
    re.IGNORECASE,
)
_CI_TESTS = re.compile(
    r"\bpytest\b|\b(?:npm|pnpm|yarn|bun)[ \t]+(?:run[ \t]+)?test\b|\bvitest\b|\btox\b|\bnox\b"
    r"|\bhatch[ \t]+test\b|\bmake[ \t]+test\b"
)
# A package-manager install (`pip install pytest`, `npm i -g promptfoo`) does not run anything.
_CI_INSTALL = re.compile(
    r"^(?:sudo(?:[ \t]+-\S+)*[ \t]+)?(?:env(?:[ \t]+\w+=\S*)+[ \t]+)?"
    r"(?:(?:python[\d.]*[ \t]+)?-m[ \t]+)?(?:pip[\d.]*|uv(?:[ \t]+(?:pip|tool))?|pipx|poetry|npm|"
    r"pnpm|yarn(?:[ \t]+global)?|bun|apt(?:-get)?|apk|brew|gem|go|conda|choco|cargo)"
    r"(?:[ \t]+-\S+)*[ \t]+(?:install|add|i|get)\b"
)
# Keys whose values are commands, across GitHub Actions (run, uses), GitLab and Travis (script,
# before_script, after_script), Azure Pipelines (script, bash, pwsh, powershell), CircleCI
# (run, command), Buildkite, Drone and Woodpecker (command, commands) and Cloud Build (args,
# entrypoint, script). Keys are compared as written: `RUN:` under `env:` is a variable.
_CI_COMMAND_KEYS = frozenset(
    {
        "run",
        "uses",
        "script",
        "before_script",
        "after_script",
        "bash",
        "pwsh",
        "powershell",
        "command",
        "commands",
        "cmd",
        "args",
        "entrypoint",
    }
)
_ARGV_KEYS = frozenset({"args", "cmd", "entrypoint"})  # lists here are one argument vector
# Jenkins steps that run a shell; the string literal after them is the command.
# The look-behind keeps file names such as 'run.sh' from being read as a step; named arguments
# may come first (`sh(returnStdout: true, script: '...')`, `sh label: 'x', script: '...'`).
_GROOVY_STEP = re.compile(
    r"(?<![\w.$/-])(?:sh|bat|pwsh|powershell)\b[ \t]*\(?[ \t]*"
    r"(?:(?!script\b)\w+[ \t]*:[ \t]*(?:'[^'\n]*'|\"[^\"\n]*\"|\w+)[ \t]*,[ \t]*)*"
    r"(?:script[ \t]*:[ \t]*)?('''|\"\"\"|'|\")"
)
# libyaml when installed: CI files can be large, and the pure-Python parser is slow.
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_GROOVY_COMMENT = re.compile(r"(?m)(?:^|[ \t])//[^\n]*")  # line comments (not https://)
_CI_SEPARATORS = re.compile(r"&&|\|\||;|\|")  # commands chained on one line
_SHELL_COMMENT = re.compile(r"(?:^|\s)#")
_LEADING_QUOTES = " \t'\"[(,"
MAX_CI_COMMAND = 10_000  # characters of one command line examined
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
# Comment lines: a comment that starts its line. Comments after code are left alone, so no string
# or regex literal has to be understood, and real code can never be blanked out by mistake.
_PY_COMMENT_LINES = re.compile(r"^[ \t]*#[^\n]*", re.MULTILINE)
_JS_COMMENT_LINES = re.compile(
    r"^[ \t]*(?://[^\n]*|/\*[^*]*(?:\*(?!/)[^*]*)*(?:\*/|\Z))", re.MULTILINE
)


@dataclass
class _Scan:
    llm_files: dict[str, int] = field(default_factory=dict)  # path -> first SDK import line
    evals: list[str] = field(default_factory=list)
    model_tests: list[str] = field(default_factory=list)  # tests that import an LLM SDK
    prompts: list[str] = field(default_factory=list)
    datasets: list[str] = field(default_factory=list)
    ci_files: list[str] = field(default_factory=list)
    ci_runs_evals: bool = False
    ci_runs_tests: bool = False
    eval_dirs: set[str] = field(default_factory=set)
    unreadable: list[str] = field(default_factory=list)
    truncated: bool = False


class EvalGapsCheck(Check):
    id = "ai.eval-gaps"
    report_rules, report_covers = declared_rules("assayly.packs.ai", id)
    title = "Evaluation gaps"
    description: ClassVar[str] = (
        "Where code calls an LLM SDK, looks for an eval suite, versioned prompts, a golden "
        "dataset and a CI job that runs the evals. Static presence checks; all for review."
    )
    reports_inputs: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        scan = _scan(ctx.target)
        for rel in scan.llm_files:  # it applies where code calls an LLM SDK
            ctx.note_input(rel)
        if not scan.llm_files:
            return [_incomplete(ctx, scan)] if scan.truncated or scan.unreadable else []
        findings: list[Finding] = []
        where = _locations(scan)
        has_evals = bool(scan.evals or scan.model_tests or scan.eval_dirs)
        if not has_evals:
            findings.append(
                ctx.finding(
                    rule_id="eval/no-evals",
                    title="LLM calls without an evaluation suite",
                    message=(
                        f"{_count(scan)} call an LLM SDK, but no eval configuration, eval "
                        "framework, eval directory or test importing an LLM SDK was found. "
                        "Changes to prompts or models cannot be checked for regressions."
                    ),
                    severity=Severity.MEDIUM,
                    tool=TOOL,
                    locations=where,
                    remediation=(
                        "Add an eval suite (for example promptfoo, DeepEval or Ragas) with cases "
                        "for the main tasks and known failure modes."
                    ),
                )
            )
        elif not (scan.ci_runs_evals or (scan.ci_runs_tests and scan.model_tests)):
            findings.append(
                ctx.finding(
                    rule_id="eval/evals-not-in-ci",
                    title="Evals are not run in CI",
                    message=(
                        "Evals were found ("
                        + ", ".join(_sample(scan.evals + scan.model_tests + sorted(scan.eval_dirs)))
                        + "), but "
                        + (
                            "no CI configuration was found."
                            if not scan.ci_files
                            else "no CI step that runs them was found in "
                            + ", ".join(_sample(scan.ci_files))
                            + "."
                        )
                    ),
                    severity=Severity.LOW,
                    tool=TOOL,
                    locations=where,
                    remediation="Run the evals in CI on changes to prompts, models or LLM code.",
                )
            )
        if not scan.prompts:
            findings.append(
                ctx.finding(
                    rule_id="eval/no-prompt-versioning",
                    title="Prompts are not versioned separately from code",
                    message=(
                        f"{_count(scan)} call an LLM SDK, but no prompt files (prompts/ directory, "
                        ".prompt, .prompty) and no prompt registry calls were found; prompts "
                        "appear to be written inline."
                    ),
                    severity=Severity.LOW,
                    tool=TOOL,
                    locations=where,
                    remediation=(
                        "Keep prompts in versioned files or a prompt registry, and record which "
                        "version produced each output."
                    ),
                )
            )
        if not scan.datasets:
            findings.append(
                ctx.finding(
                    rule_id="eval/no-golden-dataset",
                    title="No golden dataset for evaluation",
                    message=(
                        f"{_count(scan)} call an LLM SDK, but no dataset files (in eval, golden or "
                        "dataset directories) and no dataset objects in code were found."
                    ),
                    severity=Severity.LOW,
                    tool=TOOL,
                    locations=where,
                    remediation=(
                        "Collect reviewed input and expected-output pairs, including past "
                        "failures, and evaluate every change against them."
                    ),
                )
            )
        if scan.truncated or scan.unreadable:
            findings.append(_incomplete(ctx, scan))
        return findings


def _scan(target: Path) -> _Scan:
    scan = _Scan()
    read = 0
    budget = MAX_TOTAL_BYTES
    for path in iter_files(target):
        rel = path.relative_to(target).as_posix()
        parts = PurePosixPath(rel).parts
        dirs = {part.lower() for part in parts[:-1]}
        if dirs & _SKIPPED_DIRS:
            continue
        name = parts[-1]
        suffix = path.suffix.lower()
        if dirs & _EVAL_DIRS and (suffix in _DATA_SUFFIXES or suffix in _PY or suffix in _JS):
            scan.eval_dirs.update(p for p in parts[:-1] if p.lower() in _EVAL_DIRS)
            if suffix in _DATA_SUFFIXES:
                scan.datasets.append(rel)
        elif dirs & _DATASET_DIRS and suffix in _DATA_SUFFIXES:
            scan.datasets.append(rel)
        if _PROMPTFOO_CONFIG.fullmatch(name):
            scan.evals.append(rel)
        if suffix in _PROMPT_SUFFIXES or dirs & _PROMPT_DIRS:
            scan.prompts.append(rel)
        is_ci = _is_ci(parts)
        if not (is_ci or suffix in _PY or suffix in _JS):
            continue
        if read >= MAX_FILES or budget <= 0:
            # Keep walking: names and directories (datasets, prompts, configs) still count.
            scan.truncated = True
            continue
        read += 1
        text = _read(path)
        if text is None:
            scan.unreadable.append(rel)
            continue
        budget -= len(text.encode("utf-8", "replace"))  # bytes, as the limit says
        if is_ci:
            scan.ci_files.append(rel)
            _scan_ci(scan, rel, text)
            continue
        _scan_source(scan, rel, name, suffix, text)
    return scan


def _scan_source(scan: _Scan, rel: str, name: str, suffix: str, text: str) -> None:
    # Comments never count as signals: a commented-out import or registry call is not code.
    text = _without_comments(text, _PY_COMMENT_LINES if suffix in _PY else _JS_COMMENT_LINES)
    if suffix in _PY:
        llm = _PY_LLM.search(text) or _PY_GOOGLE.search(text) or _PY_BEDROCK.search(text)
        evals = _PY_EVAL.search(text)
    else:
        llm = _JS_LLM.search(text)
        evals = _JS_EVAL.search(text)
    if llm:
        scan.llm_files.setdefault(rel, text.count("\n", 0, llm.start()) + 1)
    if evals:
        scan.evals.append(rel)
    if (llm or evals) and _is_test(rel, name):
        # A test that calls a model or an eval framework; a generic CI test step runs it.
        scan.model_tests.append(rel)
    if _PROMPT_REGISTRY.search(text):
        scan.prompts.append(rel)
    if _DATASET_CODE.search(text):
        scan.datasets.append(rel)


def _without_comments(text: str, tokens: re.Pattern[str]) -> str:
    """``text`` with comment lines blanked; newlines are kept, so line numbers hold."""

    def blank(match: re.Match[str]) -> str:
        return "".join("\n" if char == "\n" else " " for char in match.group(0))

    return tokens.sub(blank, text)


def _scan_ci(scan: _Scan, rel: str, text: str) -> None:
    commands = _ci_commands(text, groovy=rel.endswith("Jenkinsfile"))
    if commands is None:
        scan.unreadable.append(rel)
        return
    for block in commands:
        for line in block.splitlines():
            code = _SHELL_COMMENT.split(line[:MAX_CI_COMMAND], maxsplit=1)[0]
            # Each chained command on its own: `pip install -e . && pytest` still runs tests,
            # and installing an eval tool does not run it.
            for command in _CI_SEPARATORS.split(code):
                command = command.lstrip(_LEADING_QUOTES)
                if _CI_INSTALL.match(command):
                    continue
                if _CI_EVAL.search(command):
                    scan.ci_runs_evals = True
                if _CI_TESTS.search(command):
                    scan.ci_runs_tests = True


def _ci_commands(text: str, *, groovy: bool) -> list[str] | None:
    """The commands a CI file runs, or None when it cannot be parsed.

    YAML files are composed into a node graph and only values under command keys are read, so
    names, ``env``, ``paths``, ``needs`` and ``if`` never count. Aliases point at nodes that are
    visited once, so a small file cannot expand into a huge one.
    """
    if groovy:
        return _groovy_commands(text)
    try:
        roots = [root for root in yaml.compose_all(text, Loader=_YAML_LOADER) if root]
    except (yaml.YAMLError, RecursionError, ValueError):
        return None
    commands: list[str] = []
    # Aliases let many mappings share one long value: the text produced is capped per file, and
    # a file over the cap counts as not fully read.
    budget = 2 * len(text) + MAX_CI_COMMAND
    seen: set[tuple[int, bool]] = set()
    stack = [(root, False) for root in roots]
    while stack:
        if budget < 0:
            return None
        node, inside = stack.pop()
        if (id(node), inside) in seen:
            continue
        seen.add((id(node), inside))
        if isinstance(node, yaml.ScalarNode):
            if inside and isinstance(node.value, str):
                commands.append(node.value)
                budget -= len(node.value)
        elif isinstance(node, yaml.SequenceNode):
            stack.extend((item, inside) for item in node.value)
        elif isinstance(node, yaml.MappingNode):
            entrypoint = ""
            for key, value in node.value:
                if _key(key) == "entrypoint" and isinstance(value, yaml.ScalarNode):
                    entrypoint = str(value.value)
            for key, value in node.value:
                name = _key(key)
                if name in _ARGV_KEYS and isinstance(value, yaml.SequenceNode):
                    # An argument vector (Cloud Build, Docker style) is one command: joined, with
                    # the entrypoint in front, so `entrypoint: pip` + `args: [install, x]` is an
                    # install. Bounded, since aliases can repeat one long item many times.
                    prefix = [entrypoint] if name == "args" and entrypoint else []
                    commands.append(_argv(prefix, value))
                    budget -= len(commands[-1]) + len(value.value)
                    continue
                stack.append((value, name in _CI_COMMAND_KEYS))
    return None if budget < 0 else commands


def _key(node: yaml.Node) -> str | None:
    return node.value if isinstance(node, yaml.ScalarNode) else None


def _argv(prefix: list[str], node: yaml.SequenceNode) -> str:
    parts = list(prefix)
    length = sum(len(p) for p in parts)
    for item in node.value:
        if length >= MAX_CI_COMMAND:
            break
        text = str(item.value) if isinstance(item, yaml.ScalarNode) else ""
        parts.append(text[:MAX_CI_COMMAND])
        length += len(parts[-1]) + 1
    return " ".join(parts)[:MAX_CI_COMMAND]


def _groovy_commands(text: str) -> list[str]:
    """String literals passed to Jenkins shell steps (``sh 'pytest'``, ``sh \"\"\"...\"\"\"``).

    Scanning resumes after each closing quote, and stops at an unclosed one, so the work stays
    linear in the file size.
    """
    text = _GROOVY_COMMENT.sub("", text)
    commands: list[str] = []
    position = 0
    while match := _GROOVY_STEP.search(text, position):
        quote = match.group(1)
        end = match.end()
        while (end := text.find(quote, end)) > 0 and text[end - 1] == "\\":
            end += 1  # an escaped quote does not close the string
        if end < 0:
            break
        commands.append(text[match.end() : end])
        position = end + len(quote)
    return commands


def _is_ci(parts: tuple[str, ...]) -> bool:
    if len(parts) == 3 and parts[:2] in _CI_DIRS:
        return parts[2].endswith((".yml", ".yaml"))
    if len(parts) == 2 and parts in {(".circleci", "config.yml"), (".buildkite", "pipeline.yml")}:
        return True
    if len(parts) == 2 and parts[0] == ".woodpecker":
        return parts[1].endswith((".yml", ".yaml"))
    return len(parts) == 1 and parts[0] in _CI_NAMES


def _is_test(rel: str, name: str) -> bool:
    lowered = name.lower()
    return (
        lowered.startswith("test_")
        or lowered.endswith("_test.py")
        or ".test." in lowered
        or ".spec." in lowered
        or any(part in {"tests", "test", "__tests__"} for part in PurePosixPath(rel).parts[:-1])
    )


def _read(path: Path) -> str | None:
    try:
        info = path.stat()
        # Only regular files: reading a FIFO or a device would block or never end.
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            return None
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None


def _locations(scan: _Scan) -> list[Location]:
    found: list[Location] = []
    for path, line in sorted(scan.llm_files.items()):
        try:
            found.append(Location(path=path, start_line=line, end_line=line))
        except ValidationError:  # a name the report cannot hold, such as one with ':' or '\'
            continue
        if len(found) == MAX_LOCATIONS:
            break
    return found


def _count(scan: _Scan) -> str:
    n = len(scan.llm_files)
    return "1 file" if n == 1 else f"{n} files"


def _sample(paths: list[str]) -> list[str]:
    """Up to five paths for a message, with control characters (legal in names) removed."""
    unique = sorted(set(paths))
    more = len(unique) - 5
    shown = [_CONTROL.sub(" ", path)[:200] for path in unique[:5]]
    return shown + ([f"{more} more"] if more > 0 else [])


def _incomplete(ctx: CheckContext, scan: _Scan) -> Finding:
    reasons = []
    if scan.truncated:
        reasons.append(
            f"More than {MAX_FILES} source and CI files or {MAX_TOTAL_BYTES // 1_000_000} MB; "
            "the rest were not read"
        )
    if scan.unreadable:
        reasons.append(
            f"{len(scan.unreadable)} file(s) could not be read or parsed, or are larger than "
            f"{MAX_BYTES // 1_000_000} MB ({', '.join(_sample(scan.unreadable))})"
        )
    return ctx.finding(
        rule_id="eval/scan-incomplete",
        title="Evaluation gap scan is incomplete",
        message="; ".join(reasons) + ". Signals in those files were missed.",
        severity=Severity.INFO,
        tool=TOOL,
    )
