"""Hostile-input harness: one file in an empty project, read by one check or reader.

Shared by the Hypothesis tests (``tests/test_hostile_input.py``) and the Atheris entry point
(``fuzz/atheris_target.py``). It is plain Python, so a failing input replays on any machine with
``python fuzz/replay.py TARGET PROPERTY FILE``. Nothing here is part of the installed package.

What must hold for every input:

- a check never ends with outcome ``error`` (the orchestrator turns any exception into that);
- every location, in a finding or an inventory, names something in the project, and its lines
  are lines the file has;
- the same input gives the same result twice;
- repeating the input four times as often takes about four times as long (:func:`scaling`).
"""

from __future__ import annotations

import re
import tempfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from assayly.checks import Check, discover_checks
from assayly.config import RunConfig
from assayly.models import CheckOutcome, Location
from assayly.orchestrator import run_check
from assayly.packs.ai.automations import AutomationsCheck, load_prices
from assayly.packs.app._dbt_config import harmless_option_ends
from assayly.packs.app._lockfiles import read_pins
from assayly.packs.app.deps import DependencyExistenceCheck
from assayly.runner import LocalRunner

DEMO = Path(__file__).resolve().parents[1] / "demo" / "app"
# The scaling property reads the input repeated to SMALL_BYTES and to four times that. Inputs longer
# than MAX_UNIT_BYTES are cut before they are repeated. SLACK_SECONDS is added to the time allowed,
# so that readings of a few milliseconds prove nothing either way.
SMALL_BYTES = 24_000
MAX_UNIT_BYTES = 512
SLACK_SECONDS = 1.0
_LINE_ENDS = re.compile(r"\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


class Failure(Exception):
    """An input broke one of the properties. The message names the target and the file name."""


@dataclass(frozen=True)
class Target:
    """What reads the file, and the file names to try with the demo files that seed each.

    ``names`` maps a path in the project to a glob under ``demo/app`` (or ``""``) whose files are
    start inputs for that name, read when the fuzzing starts: copies of the demo's manifests would
    be picked up by dependency and secret scanners.
    """

    run: Callable[[Path, str, bytes], Any]
    names: dict[str, str]
    seeds: dict[str, str]  # extra start inputs by name, for formats the demo does not have


_TEST_TS = """import { Pool } from "pg";
const pool = new Pool({ connectionString: process.env.DATABASE_URL! });
vi.mock("./mail", async (get) => ({ ...(await get<typeof import("./mail")>()) }));
beforeEach(async () => { await pool.query(`TRUNCATE ${"orders" as string}, items`); });
it("fails", async () => { await expect(pool.query("DROP TABLE a")).rejects.toThrow(); });
"""
_TEST_JS = """const { Sequelize } = require("sequelize");
const db = new Sequelize(process.env.DATABASE_URL);
beforeEach(() => db.sync({ force: true }));
"""


class _Registry(DependencyExistenceCheck):
    """app.deps-exist with a registry that answers from the name alone, without the network."""

    def __init__(self) -> None:
        super().__init__(http=self, retry_delay=0.0)

    def status(self, url: str) -> int:
        return 404 if len(url) % 2 else 200


def check_target(check_id: str, instance: Check | None = None) -> Callable[[Path, str, bytes], Any]:
    """A reader that runs one check, the installed one of that id unless ``instance`` is given."""

    def run(root: Path, name: str, data: bytes) -> Any:
        check = instance or _installed()[check_id]
        config = RunConfig(target=root, output_dir=root.parent / "out", allow_network=True)
        result, findings, inventories, _proofs, read = run_check(
            check, config, LocalRunner(env={}), "fuzz", set()
        )
        if result.outcome is CheckOutcome.ERROR:
            raise Failure(f"{check_id} ended with an error: {result.message}")
        lines: dict[str, int | None] = {}
        for item in [*findings, *inventories]:
            for place in _locations(item):
                _inside(root, place, getattr(item, "rule_id", "inventory"), lines)
        return (
            result.model_dump(),
            [finding.model_dump() for finding in findings],
            [inventory.model_dump() for inventory in inventories],
            sorted(read),
        )

    return run


_CHECKS: dict[str, Check] = {}


def _installed() -> dict[str, Check]:
    if not _CHECKS:
        _CHECKS.update(discover_checks().checks)
    return _CHECKS


def _locations(value: object) -> Iterator[Location]:
    """Every location held anywhere in a model: its own fields, lists, mappings, nested models."""
    if isinstance(value, Location):
        yield value
    elif isinstance(value, BaseModel):
        for name in type(value).model_fields:
            yield from _locations(getattr(value, name))
    elif isinstance(value, dict):
        for item in value.values():
            yield from _locations(item)
    elif isinstance(value, list | tuple | set | frozenset):
        for item in value:
            yield from _locations(item)


def _inside(root: Path, place: Location, rule: str, lines: dict[str, int | None]) -> None:
    if place.path not in lines:
        lines[place.path] = _line_count(root / place.path)
    count = lines[place.path]
    if count == 0:
        raise Failure(f"rule {rule}: location {place.path!r} is not in the project")
    first = place.start_line or place.end_line
    if count is not None and first is not None:
        last = place.end_line or first
        if not 1 <= first <= last <= count:
            raise Failure(f"rule {rule}: lines {first}-{last} of {place.path!r}, which has {count}")


def _line_count(path: Path) -> int | None:
    """Lines of a file: 0 when the path does not exist, None for a folder.

    The most lines any reading of the bytes can give, plus the line after the last one.
    """
    if not path.exists():
        return 0
    if not path.is_file():
        return None
    data = path.read_bytes()
    return 1 + max(
        len(_LINE_ENDS.findall(data.decode(encoding, "replace")))
        for encoding in ("utf-8", "latin-1")
    )


def _pins(_root: Path, name: str, data: bytes) -> Any:
    try:
        return read_pins(name.rsplit("/", 1)[-1], data.decode("utf-8", "replace"))
    except ValueError:  # its documented answer to a file it cannot read
        return None


def _dbt_options(_root: Path, _name: str, data: bytes) -> Any:
    return sorted(harmless_option_ends(data, 2_000))


_WORKFLOW = ".github/workflows/*.yml"
TARGETS: dict[str, Target] = {
    "agent-config": Target(
        check_target("ai.agent-config"),
        {
            ".claude/settings.json": ".claude/settings.json",
            ".codex/config.toml": ".codex/config.toml",
            ".gemini/settings.json": ".gemini/settings.json",
            ".github/workflows/a.yml": _WORKFLOW,
            ".gitlab-ci.yml": "**/.gitlab-ci.yml",
            "package.json": "**/package.json",
            "Dockerfile": "**/Dockerfile",
            "scripts/a.sh": "",
            "Makefile": "",
        },
        {
            "scripts/a.sh": "#!/bin/sh\nset -e\ncat <<EOF\nx\nEOF\nclaude -p 'a\nb' --yolo\n",
            "Makefile": "fix:\n\tclaude -p x \\\n\t  --dangerously-skip-permissions\n",
            "Dockerfile": "FROM a\nRUN claude -p x --dangerously-skip-permissions <<EOF\nx\nEOF\n",
            ".gitlab-ci.yml": "a:\n  script:\n    - >\n      claude -p x \\\n      --yolo\n",
        },
    ),
    "automations": Target(
        # With its price list read once: reading it takes longer than reading a generated file.
        check_target("ai.automations", AutomationsCheck(load_prices())),
        {
            ".github/workflows/a.yml": _WORKFLOW,
            "vercel.json": "",
            "wrangler.toml": "",
            "wrangler.jsonc": "",
            "crontab": "",
            "cron.d/job": "",
            "k8s/job.yaml": "",
            "render.yaml": "",
            "netlify.toml": "",
            "netlify/functions/a.mjs": "",
            "supabase/migrations/1_a.sql": "",
        },
        {
            "vercel.json": '{"crons": [{"path": "/api/a", "schedule": "*/5 * * * *"}]}',
            "wrangler.toml": 'name = "a"\nmain = "a.js"\n[triggers]\ncrons = ["0 * * * *"]\n',
            "wrangler.jsonc": '{"name": "a", // c\n "triggers": {"crons": ["0 0 * * 1"]}}',
            "crontab": "CRON_TZ=UTC\n*/5 * * * * run a\n@daily run b\n",
            "cron.d/job": "0 3 * * 1-5 root run a\n",
            "k8s/job.yaml": "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: a\n"
            'spec:\n  schedule: "0 * * * *"\n  jobTemplate: {}\n',
            "render.yaml": "services:\n  - type: cron\n    name: a\n"
            '    schedule: "0 * * * *"\n    startCommand: python a.py\n',
            "netlify.toml": '[functions]\ndirectory = "netlify/functions"\n'
            '[functions."a"]\nschedule = "@hourly"\n',
            "netlify/functions/a.mjs": 'export const config = { schedule: "*/5 * * * *" };\n',
            "supabase/migrations/1_a.sql": "select cron.schedule('a', '30 seconds', $$ select\n"
            "net.http_post(url := 'https://a.example/functions/v1/a') $$);\n"
            "select cron.alter_job(job_id := (select jobid from cron.job where jobname = 'a'),\n"
            "active := false);\nselect cron.unschedule('a');\n",
        },
    ),
    "eval-gaps": Target(
        check_target("ai.eval-gaps"),
        {
            "app/a.py": "services/reports/*.py",
            "app/a.js": "server/*.js",
            ".github/workflows/a.yml": _WORKFLOW,
            "Jenkinsfile": "",
            "prompts/a.prompt": "",
        },
        {
            "Jenkinsfile": "pipeline { stages { stage('t') { steps { sh 'promptfoo eval' } } } }",
            "prompts/a.prompt": "You are a helpful assistant.\n",
        },
    ),
    "mcp-config": Target(
        check_target("ai.mcp-config"),
        {
            ".mcp.json": ".cursor/mcp.json",
            ".vscode/mcp.json": ".vscode/mcp.json",
            ".gemini/settings.json": ".gemini/settings.json",
            ".codex/config.toml": ".codex/config.toml",
        },
        {},
    ),
    "model-lifecycle": Target(
        check_target("ai.model-lifecycle"),
        {"app/a.py": "services/reports/*.py", "app/a.js": "server/*.js"},
        {},
    ),
    "ci-workflows": Target(
        check_target("app.ci-workflows"), {".github/workflows/a.yml": _WORKFLOW}, {}
    ),
    "config-credentials": Target(
        check_target("app.config-credentials"),
        {"compose.yaml": "compose.yaml", ".env": ".env.example", "profiles.yml": ""},
        {
            "profiles.yml": "a:\n  target: dev\n  outputs:\n    dev:\n      type: postgres\n"
            "      password: \"{{ env_var('NAME') }}\"\n",
        },
    ),
    "gitlab-ci": Target(check_target("app.gitlab-ci"), {".gitlab-ci.yml": "**/.gitlab-ci.yml"}, {}),
    "project-hygiene": Target(
        check_target("app.project-hygiene"),
        {
            "package.json": "**/package.json",
            "pyproject.toml": "**/pyproject.toml",
            "requirements.txt": "",
            ".nvmrc": ".nvmrc",
            ".tool-versions": "**/.tool-versions",
            "Dockerfile": "**/Dockerfile",
        },
        {"requirements.txt": "a==1.0\nb>=2 ; python_version < '3.9'\n-r other.txt\n"},
    ),
    "supabase-rls": Target(
        check_target("app.supabase-rls"),
        {"supabase/migrations/1_init.sql": "supabase/migrations/*.sql"},
        {},
    ),
    "test-isolation": Target(
        check_target("app.test-isolation"),
        {
            "tests/test_a.py": "**/conftest.py",
            "conftest.py": "**/conftest.py",
            "tests/a.test.ts": "",
            "tests/a.test.tsx": "",
            "tests/a.spec.js": "",
        },
        {
            "tests/a.test.ts": _TEST_TS,
            "tests/a.test.tsx": _TEST_TS,
            "tests/a.spec.js": _TEST_JS,
        },
    ),
    "deps-exist": Target(
        check_target("app.deps-exist", _Registry()),
        {
            "package.json": "**/package.json",
            "pyproject.toml": "**/pyproject.toml",
            "requirements.txt": "",
        },
        {"requirements.txt": "a==1.0\nb[c]>=2\ngit+https://example.com/d.git#egg=d\n"},
    ),
    "lockfiles": Target(
        _pins,
        {
            "package-lock.json": "",
            "yarn.lock": "",
            "uv.lock": "",
            "poetry.lock": "",
            "Pipfile.lock": "",
            "requirements.txt": "",
        },
        {
            "package-lock.json": '{"lockfileVersion": 3, "packages": '
            '{"node_modules/a": {"version": "1.0.0"}}}',
            "yarn.lock": 'a@^1.0.0:\n  version "1.0.0"\n\n"b@npm:^2":\n  version: 2.0.0\n',
            "uv.lock": 'version = 1\n[[package]]\nname = "a"\nversion = "1.0.0"\n',
            "poetry.lock": '[[package]]\nname = "a"\nversion = "1.0.0"\n',
            "Pipfile.lock": '{"default": {"a": {"version": "==1.0.0"}}, "develop": {}}',
            "requirements.txt": "a==1.0.0 \\\n    --hash=sha256:00\nb===2\n",
        },
    ),
    "dbt-options": Target(
        _dbt_options,
        {"models/a.sql": ""},
        {"models/a.sql": "{{ config(materialized='table', unique_key = \"id\") }}\nselect 1\n"},
    ),
}


# What generated files are made of, by format: enough of each one's own words to get past its
# parser. The tests draw from these lists, and the fuzzer gets them as its dictionary.
_COMMON = ["\n", " ", "\t", "\r\n", "\x00", "\u2028", "\ufeff", "\x85", "é", "\\", "a", "1"]
_SHELL = ["cat <<EOF", "<<-'A'", "EOF", "\\\n", "'", '"', "`", "$(", ")", "claude", "--yolo",
          "--dangerously-skip-permissions", " -p x", "#", ";", "&&", "|", "RUN ", "x=", "{", "}",
]  # fmt: skip
_YAML = ["- ", ": ", "&a ", "*a", "<<: ", "|\n", ">-\n", "  ", "'", '"', "{", "}", "[", "]", "!!",
         "run", "schedule", "cron", "0 * * * *", "on", "jobs", "steps", "uses", "a/b@v1", "#",
         "${{ x }}", "script", "include", "services", "environment", "password", "---\n",
]  # fmt: skip
_JSON = ["{", "}", "[", "]", '"', ":", ",", "//", "/*", "*/", "null", "1e999", "mcpServers",
         "command", "args", "env", "scripts", "dependencies", "crons", "version", "packages",
]  # fmt: skip
_TOML = ["[", "]", "[[", "]]", " = ", '"', "'", '"""', ".", "mcp_servers", "command", "{", "}",
         ",", "#", "project", "dependencies", "package", "name", "version", "triggers",
]  # fmt: skip
_SQL = ["create table ", "alter table ", "drop table ", "a", ".", ";", "'", "$$", "$a$", "--", "/*",
        "*/", "(", ")", " enable row level security", '"', "do ", "execute ", "{{", "}}",
        "config(", "=", ",", "if not exists ", "public",
]  # fmt: skip
_CODE = ["import ", "def a", "(", ")", ":", "    ", '"', "'", '"""', "#", "//", "/*", "*/", "`",
         "gpt-4", "claude-3-opus-20240229", "model=", "os.environ", "DROP TABLE a", "execute(",
         "@pytest.fixture", "openai", "{", "}", "=", "[", "]", ",",
]  # fmt: skip
_TEXT = ["A=", "PASSWORD=", "x", '"', "'", "#", "$", "{", "}", "*/5 * * * *", "@daily", " root ",
         "==", "-r ", "[", "]", ">=1", "20", "lts/*", "python 3.12", "nodejs ", ";", "@",
]  # fmt: skip
_SCRIPT = [
    "import ", " from ", "'pg'", "export ", "{", "}", "(", ")", "=>", "async ", "await ", "`", "${",
    "pool", ".query", "'DROP TABLE a'", "TRUNCATE a", ".deleteMany()", ".delete(a)", ".where(b)",
    "process.env", ".DATABASE_URL", "[", "]", "??", "?", ":", "===", "'test'", "new Pool", "//",
    "const a = ", "function a", "class A", "as any", "<", ">", "expect", ".rejects", ".toThrow()",
    "vi.mock", "/*", "*/", ";", ",", "=", "using ", "typeof import('a')", "'", '"',
]  # fmt: skip
_BY_SUFFIX = {
    ".yml": _YAML, ".yaml": _YAML, ".json": _JSON, ".jsonc": _JSON, ".toml": _TOML, ".lock": _TOML,
    ".sql": _SQL, ".py": _CODE, ".js": [*_CODE, *_SCRIPT], ".sh": _SHELL,
    ".ts": _SCRIPT, ".tsx": [*_SCRIPT, "<A>", "</A>", "<a b={"],
}  # fmt: skip
_BY_NAME = {"Dockerfile": _SHELL, "Makefile": _SHELL, "Jenkinsfile": _CODE, "yarn.lock": _YAML}


def words(name: str) -> list[str]:
    """Words of the format a file of this name is read as, and a few awkward characters."""
    last = name.rsplit("/", 1)[-1]
    return [*_COMMON, *_BY_NAME.get(last, _BY_SUFFIX.get(Path(last).suffix, _TEXT))]


def seeds(target: str) -> Iterator[tuple[str, bytes]]:
    """(name, start input) pairs of a target: the demo's files, then the extra ones."""
    spec = TARGETS[target]
    for name, pattern in spec.names.items():
        for path in sorted(DEMO.glob(pattern)) if pattern else ():
            if path.is_file():
                yield name, path.read_bytes()
        if name in spec.seeds:
            yield name, spec.seeds[name].encode("utf-8")


def run(target: str, name: str, data: bytes) -> Any:
    """Read ``data`` as the file ``name``, twice. Raises :class:`Failure`; returns the result."""
    spec = TARGETS[target]
    try:
        first = _read(spec, name, data)
        second = _read(spec, name, data)
    except Failure as exc:
        raise Failure(f"{target}, as {name}: {exc}") from None
    if first != second:
        raise Failure(f"{target}, as {name}: two readings of the same file differ")
    return first


def scaling(target: str, name: str, unit: bytes) -> tuple[float, float]:
    """Read ``unit`` repeated to ``SMALL_BYTES`` and to four times that; seconds of each.

    Raises :class:`Failure` when the larger file takes more than eight times as long, with a second
    of slack: a reader whose time grows with the square of the size takes sixteen times as long.
    Measured again before it is reported, so that one pause of the machine is not a failure.
    """
    unit = unit[:MAX_UNIT_BYTES]
    if not unit:
        return 0.0, 0.0
    spec = TARGETS[target]
    count = -(-SMALL_BYTES // len(unit))
    try:
        for _attempt in range(2):
            small = _seconds(spec, name, unit * count)
            large = _seconds(spec, name, unit * count * 4)
            if large <= 8 * small + SLACK_SECONDS:
                return small, large
    except Failure as exc:
        raise Failure(f"{target}, as {name}, repeated: {exc}") from None
    raise Failure(
        f"{target}, as {name}: {len(unit) * count * 4} bytes took {large:.1f} s, "
        f"a quarter of them {small:.1f} s"
    )


PROPERTIES = ("read", "repeated")  # what a fuzzer's input is tried for: see one_input


def from_bytes(target: str, data: bytes) -> tuple[str, bytes]:
    """Split a fuzzer's input: its first byte picks the file name, the rest is the content."""
    names = list(TARGETS[target].names)
    if not data:
        return names[0], b""
    return names[data[0] % len(names)], data[1:]


def to_bytes(target: str, name: str, content: bytes) -> bytes:
    """The fuzzer's input for a file name and content: the reverse of :func:`from_bytes`."""
    return bytes([list(TARGETS[target].names).index(name)]) + content


def write_corpus(target: str, folder: Path) -> int:
    """Write the start inputs of a target as a fuzzer's corpus; how many were written."""
    folder.mkdir(parents=True, exist_ok=True)
    count = 0
    for count, (name, content) in enumerate(seeds(target), 1):
        (folder / f"seed-{count:03d}").write_bytes(to_bytes(target, name, content))
    return count


def write_dictionary(target: str, path: Path) -> int:
    """Write the words of a target's formats as a libFuzzer dictionary; how many were written."""
    found = sorted({word for name in TARGETS[target].names for word in words(name)})
    lines = []
    for word in found:
        text = "".join(
            chr(byte) if 0x20 <= byte < 0x7F and byte not in b'"\\' else f"\\x{byte:02X}"
            for byte in word.encode("utf-8")
        )
        lines.append(f'"{text}"\n')
    path.write_text("".join(lines), encoding="ascii", newline="\n")
    return len(lines)


def one_input(target: str, data: bytes, repeated: bool = False) -> None:
    """A fuzzer's entry point: read the input as a file twice, or repeated at two sizes.

    The second takes about a second an input, so a fuzzer runs it apart from the first.
    """
    name, content = from_bytes(target, data)
    if repeated:
        scaling(target, name, content)
    else:
        run(target, name, content)


def load_checks() -> None:
    """Import every installed check now. A fuzzer calls this while it instruments imports: checks
    are found through entry points, and would otherwise be imported after it stopped looking."""
    _installed()


def _read(spec: Target, name: str, data: bytes) -> Any:
    with tempfile.TemporaryDirectory(prefix="assayly-fuzz-") as work:
        root = Path(work) / "project"
        path = root / name
        path.parent.mkdir(parents=True)
        path.write_bytes(data)
        return spec.run(root, name, data)


def _seconds(spec: Target, name: str, data: bytes) -> float:
    start = time.perf_counter()
    _read(spec, name, data)
    return time.perf_counter() - start
