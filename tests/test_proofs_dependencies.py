"""Proof tests for dependency findings: app.deps-exist and app.osv."""

from __future__ import annotations

import ast
import json
import os
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from assayly.config import RunConfig
from assayly.models import FindingStatus
from assayly.orchestrator import run_audit
from assayly.packs.app._lockfiles import normalise_version, pinned_versions, readable
from assayly.packs.app.deps import DependencyExistenceCheck
from assayly.packs.app.osv import OsvScannerCheck
from assayly.proofs import TEMPLATES, ProofSpec, parse, render
from assayly.proofs.run import Outcome, Verdict, run_proofs, verify_run
from assayly.reporters import JsonReporter
from assayly.runner import LocalRunner, ProcessResult
from assayly.storage import LocalStorage
from conftest import FakeRunner, run_checks
from test_pack_deps import FakeHttp

RUNNER = LocalRunner(env=dict(os.environ))
NPM = "https://registry.npmjs.org/"
PYPI = "https://pypi.org/pypi/"


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _outcome(target: Path, template: str, **facts: Any) -> Outcome:
    source = render(ProofSpec("f/1", template, facts))
    return run_proofs({"proof-001.py": source}, target, RUNNER, 60)["proof-001.py"]


def _package_json(**deps: str) -> str:
    return json.dumps({"name": "demo-app", "dependencies": deps})


# --- shared parts ----------------------------------------------------------------------------


def test_parts_import_only_the_standard_library_and_earlier_parts() -> None:
    import sys

    for template, parts in TEMPLATES.items():
        for index, part in enumerate(parts):
            package, _, module = part.rpartition(":")
            if not package:
                continue
            path = Path(__import__(f"{package}.{module}", fromlist=["_"]).__file__ or "")
            earlier = {f"{p.replace(':', '.')}" for p in parts[:index]}
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = (
                    [a.name for a in node.names]
                    if isinstance(node, ast.Import)
                    else [node.module or ""]
                    if isinstance(node, ast.ImportFrom)
                    else []
                )
                for name in names:
                    top = name.split(".")[0]
                    assert top in sys.stdlib_module_names or name in earlier, (template, part, name)


@pytest.mark.parametrize("template", ["dependency_removed", "vulnerable_version_removed"])
def test_rendered_dependency_proofs_are_self_contained(template: str) -> None:
    source = render(ProofSpec("f/1", template, {}))

    imports = [line for line in source.splitlines() if line.startswith(("import", "from"))]
    assert not [line for line in imports if "assayly" in line or line.startswith("from _")]
    compile(source, "proof.py", "exec")


# --- app.deps-exist --------------------------------------------------------------------------

DEP = {"ecosystem": "npm", "name": "ghost-lib", "file": "package.json", "files": ["package.json"]}
PY_DEP = {
    "ecosystem": "PyPI",
    "name": "ghost_package",
    "file": "requirements.txt",
    "files": ["requirements.txt"],
}


@pytest.mark.parametrize(
    ("files", "facts", "expected"),
    [
        ({"package.json": _package_json(**{"ghost-lib": "^1.0.0"})}, DEP, Outcome.FAILED),
        ({"package.json": _package_json(react="^18.0.0")}, DEP, Outcome.PASSED),
        ({}, DEP, Outcome.PASSED),  # manifest removed
        # Moved to another manifest: still declared.
        (
            {
                "package.json": _package_json(react="^18.0.0"),
                "web/package.json": _package_json(**{"ghost-lib": "1"}),
            },
            DEP,
            Outcome.FAILED,
        ),
        # Behind a private registry: the audit still reports it, for review.
        (
            {
                "package.json": _package_json(**{"ghost-lib": "1"}),
                ".npmrc": "registry=https://npm.internal.example/\n",
            },
            DEP,
            Outcome.FAILED,
        ),
        # Replaced by a local folder: no registry install any more.
        ({"package.json": _package_json(**{"ghost-lib": "file:../ghost"})}, DEP, Outcome.PASSED),
        ({"package.json": "{ broken"}, DEP, Outcome.ERROR),
        # Replaced by a folder: the reader skips it, so it cannot show the dependency is gone.
        ({"package.json/x.json": _package_json(react="1")}, DEP, Outcome.ERROR),
        # Another manifest that cannot be parsed does not hide the result.
        (
            {"package.json": _package_json(react="1"), "web/package.json": "{ broken"},
            DEP,
            Outcome.PASSED,
        ),
        ({"requirements.txt": "Ghost.Package==1.0\n"}, PY_DEP, Outcome.FAILED),
        ({"requirements.txt": "requests==2.0\n"}, PY_DEP, Outcome.PASSED),
        (
            {
                "requirements.txt": "",
                "pyproject.toml": '[project]\ndependencies = ["ghost-package"]',
            },
            PY_DEP,
            Outcome.FAILED,
        ),
    ],
)
def test_dependency_proof(
    tmp_path: Path, files: dict[str, str], facts: dict[str, Any], expected: Outcome
) -> None:
    for rel, text in files.items():
        _write(tmp_path, rel, text)

    assert _outcome(tmp_path, "dependency_removed", **facts) is expected


def test_only_confirmed_missing_dependencies_get_a_proof(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    online = config.model_copy(update={"allow_network": True})
    _write(online.target, "package.json", _package_json(**{"ghost-lib": "1", "@acme/x": "1"}))
    http = FakeHttp({f"{NPM}ghost-lib": 404, f"{NPM}@acme/x": 404})

    report = run_checks(online, clock, RUNNER, DependencyExistenceCheck(http=http, retry_delay=0))

    [test] = report.proof_tests
    finding = next(f for f in report.findings if f.id == test.finding_id)
    assert finding.status is FindingStatus.CONFIRMED and "ghost-lib" in finding.title
    assert test.fails_before_fix is True


DEPS_PARITY: list[tuple[str, dict[str, str], dict[str, str]]] = [
    (
        "dependency removed",
        {"package.json": _package_json(**{"ghost-lib": "1", "react": "1"})},
        {"package.json": _package_json(react="1")},
    ),
    (
        "dependency renamed",
        {"requirements.txt": "ghost-package==1\n"},
        {"requirements.txt": "requests==2\n"},
    ),
    (
        "dependency moved",
        {"package.json": _package_json(**{"ghost-lib": "1"})},
        {"package.json": _package_json(), "web/package.json": _package_json(**{"ghost-lib": "1"})},
    ),
    (
        "private registry added",
        {"package.json": _package_json(**{"ghost-lib": "1"})},
        {".npmrc": "registry=https://npm.internal.example/\n"},
    ),
    (
        "workspace sibling",
        {"package.json": _package_json(**{"ghost-lib": "1"})},
        {
            "package.json": json.dumps(
                {"name": "root", "workspaces": ["libs/*"], "dependencies": {"ghost-lib": "1"}}
            ),
            "libs/ghost/package.json": json.dumps({"name": "ghost-lib"}),
        },
    ),
]


@pytest.mark.parametrize(("case", "before", "after"), DEPS_PARITY, ids=[c[0] for c in DEPS_PARITY])
def test_dependency_proof_agrees_with_the_check(
    tmp_path: Path, case: str, before: dict[str, str], after: dict[str, str]
) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    for rel, text in before.items():
        _write(target, rel, text)
    http = FakeHttp({f"{NPM}ghost-lib": 404, f"{PYPI}ghost-package/json": 404})
    checks = {"app.deps-exist": DependencyExistenceCheck(http=http, retry_delay=0)}
    storage = LocalStorage(out)
    config = RunConfig(target=target, output_dir=out, allow_network=True)
    report = run_audit(config, checks=checks, runner=RUNNER, storage=storage, reporters=[]).report
    [test] = report.proof_tests
    assert test.fails_before_fix is True, report.run.notes
    source = (storage.run_dir(config.tenant_id, report.run_id) / test.path).read_text("utf-8")
    spec = parse(source, test.path)
    assert spec is not None

    for rel, text in after.items():
        _write(target, rel, text)
    fixed = run_audit(config, checks=checks, runner=FakeRunner(), storage=storage, reporters=[])
    still = any(
        f.rule_id == "dependency-not-in-registry" and f.message.startswith(f"{spec.facts['name']} ")
        for f in fixed.report.findings
    )

    expected = Outcome.FAILED if still else Outcome.PASSED
    assert run_proofs({test.path: source}, target, RUNNER, 60)[test.path] is expected, case


# --- app.osv ---------------------------------------------------------------------------------

LOCKS: list[tuple[str, str, str, str, str, str, str]] = [
    # (file, ecosystem, name, version, text that pins it, text after the upgrade,
    #  text after a wrong fix: another package upgraded, the vulnerable one left as it was)
    (
        "package-lock.json",
        "npm",
        "lodash",
        "4.17.20",
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app"},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/x/node_modules/lodash": {"version": "4.17.21"},
                },
            }
        ),
        json.dumps(
            {"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.21"}}}
        ),
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/lodash": {"version": "v4.17.20"},
                    "node_modules/x": {"version": "2.0.0"},
                },
            }
        ),
    ),
    (
        "package-lock.json",
        "npm",
        "lodash",
        "4.17.20",
        json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "a": {"version": "1.0.0", "dependencies": {"lodash": {"version": "4.17.20"}}}
                },
            }
        ),
        json.dumps({"lockfileVersion": 1, "dependencies": {"lodash": {"version": "4.17.201"}}}),
        json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "a": {"version": "1.0.1", "dependencies": {"lodash": {"version": "4.17.20"}}}
                },
            }
        ),
    ),
    (
        "yarn.lock",
        "npm",
        "@scope/pkg",
        "1.2.3",
        '# yarn lockfile v1\n\n"@scope/pkg@^1.2.0", "@scope/pkg@^1.0.0":\n  version "1.2.3"\n'
        '  resolved "https://registry.yarnpkg.com/x"\n',
        '"@scope/pkg@^1.2.0":\n  version "1.2.30"\n',
        '"@scope/other@^1":\n  version "1.0.1"\n\n"@scope/pkg@^1.2.0":\n  version "1.2.3"\n',
    ),
    (
        "yarn.lock",
        "npm",
        "left-pad",
        "1.3.0",
        '__metadata:\n  version: 6\n\n"left-pad@npm:^1.0.0":\n  version: 1.3.0\n',
        '"left-pad@npm:^1.0.0":\n  version: 1.3.1\n',
        '"left-pad@npm:^1.0.0":\n  version: 1.3.0\n\n"right-pad@npm:^1":\n  version: 1.0.1\n',
    ),
    (
        "poetry.lock",
        "PyPI",
        "Jinja2",
        "2.10",
        '[[package]]\nname = "jinja2"\nversion = "2.10.0"\n',
        '[[package]]\nname = "jinja2"\nversion = "2.10.1"\n',
        '[[package]]\nname = "jinja2"\nversion = "0!2.10"\n'
        '[[package]]\nname = "x"\nversion = "2"\n',
    ),
    (
        "uv.lock",
        "PyPI",
        "flask",
        "3.0.0",
        'version = 1\n[[package]]\nname = "flask"\nversion = "3.0.0"\n',
        'version = 1\n[[package]]\nname = "flask"\nversion = "3.0.3"\n',
        'version = 1\n[[package]]\nname = "Flask"\nversion = "3.0"\n'
        '[[package]]\nname = "x"\nversion = "2"\n',
    ),
    (
        "Pipfile.lock",
        "PyPI",
        "django",
        "4.2.0",
        json.dumps({"default": {}, "develop": {"django": {"version": "==4.2"}}}),
        json.dumps({"default": {"django": {"version": "==4.2.11"}}}),
        json.dumps(
            {"default": {"x": {"version": "==2"}}, "develop": {"django": {"version": "==4.2"}}}
        ),
    ),
    (
        "requirements.txt",
        "PyPI",
        "jinja2",
        "2.10.0",
        "flask==3.0.0\nJinja2[i18n] == 2.10 ; python_version > '3' \\\n  --hash=sha256:abc\n",
        "flask==3.0.0\njinja2==2.10.1\n",
        "flask==3.0.3\njinja2 (==2.10.0)\n",
    ),
    (
        "Cargo.lock",
        "crates.io",
        "time",
        "0.1.43",
        'version = 3\n[[package]]\nname = "time"\nversion = "0.1.43"\n',
        'version = 3\n[[package]]\nname = "time"\nversion = "0.3.36"\n',
        'version = 3\n[[package]]\nname = "time"\nversion = "0.1.43"\n'
        '[[package]]\nname = "x"\nversion = "2.0.0"\n',
    ),
]


@pytest.mark.parametrize(
    ("file", "ecosystem", "name", "version", "before", "after", "wrong"), LOCKS
)
def test_vulnerable_version_proof(
    tmp_path: Path,
    file: str,
    ecosystem: str,
    name: str,
    version: str,
    before: str,
    after: str,
    wrong: str,
) -> None:
    facts = {"file": f"api/{file}", "ecosystem": ecosystem, "name": name, "version": version}
    lock = tmp_path / "api" / file
    lock.parent.mkdir()

    lock.write_text(before, encoding="utf-8")
    assert _outcome(tmp_path, "vulnerable_version_removed", **facts) is Outcome.FAILED

    lock.write_text(after, encoding="utf-8")
    assert _outcome(tmp_path, "vulnerable_version_removed", **facts) is Outcome.PASSED

    assert wrong != before
    lock.write_text(wrong, encoding="utf-8")
    assert _outcome(tmp_path, "vulnerable_version_removed", **facts) is Outcome.FAILED

    lock.unlink()
    assert _outcome(tmp_path, "vulnerable_version_removed", **facts) is Outcome.PASSED


@pytest.mark.parametrize(
    ("file", "text"),
    [
        ("package-lock.json", "{ broken"),
        ("package-lock.json", '{"packages": []}'),
        ("poetry.lock", "[[package]\n"),
        ("Pipfile.lock", '{"default": {"x": "==1"}}'),
        ("requirements.txt", "x==\n"),  # pip rejects a pin without a version
        # A pin moved into an included file is still installed.
        ("requirements.txt", "-r pins.txt\n"),
        ("requirements.txt", "flask==3\n--requirement=base/pins.txt\n"),
        ("yarn.lock", '<<<<<<< HEAD\nx@^1:\n  version "1"\n=======\n>>>>>>> b\n'),
        ("yarn.lock", "x@^1:\n  version: [\n"),
        ("yarn.lock", 'x@^1:\n  resolved "https://r/x.tgz"\n'),  # an entry without a version
        ("yarn.lock", "x@^1\n"),
        ("yarn.lock", 'x@^1:\n  resolved "https://r/x.tgz"\n\ny@^1:\n  version "1"\n'),
        ("requirements.txt", "x (==)\n"),
    ],
)
def test_an_unreadable_lockfile_is_an_error_not_a_fix(tmp_path: Path, file: str, text: str) -> None:
    _write(tmp_path, file, text)
    facts = {"file": file, "ecosystem": "npm", "name": "x", "version": "1"}

    assert _outcome(tmp_path, "vulnerable_version_removed", **facts) is Outcome.ERROR


def test_a_lockfile_replaced_by_a_folder_is_an_error_not_a_fix(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").mkdir()
    facts = {"file": "package-lock.json", "ecosystem": "npm", "name": "x", "version": "1"}

    assert _outcome(tmp_path, "vulnerable_version_removed", **facts) is Outcome.ERROR


def test_versions_are_compared_exactly() -> None:
    text = "pkg==1.2.30\n"

    assert pinned_versions("requirements.txt", text, "PyPI", "pkg") == {"1.2.30"}
    assert normalise_version("PyPI", "1.2.3") not in pinned_versions(
        "requirements.txt", text, "PyPI", "pkg"
    )
    assert not readable("pnpm-lock.yaml")
    # PEP 440 spellings of one version are the same version.
    for a, b in [
        ("2.10", "0!2.10"),
        ("1!2.0", "1!2.0.0"),
        ("1.0-rc1", "1.0rc1"),
        ("1.0-1", "1.0.post1"),
    ]:
        assert normalise_version("PyPI", a) == normalise_version("PyPI", b), (a, b)
    assert normalise_version("PyPI", "1!2.0") != normalise_version("PyPI", "2.0")
    for ecosystem in ("npm", "crates.io"):
        for spelling in ("v4.17.20", "=4.17.20", " 4.17.20+build.1"):
            assert normalise_version(ecosystem, spelling) == "4.17.20", (ecosystem, spelling)
        assert normalise_version(ecosystem, "4.17.20-rc.1") != "4.17.20"
    assert normalise_version("PyPI", "1.0.post") == normalise_version("PyPI", "1.0.post0")
    assert normalise_version("PyPI", "1.0-1") != normalise_version("PyPI", "1.0-1.dev0")
    # Names are compared whole: "jinja" is another package than "jinja2".
    assert pinned_versions("requirements.txt", "jinja==2.10\n", "PyPI", "jinja2") == set()


@pytest.mark.parametrize(
    ("file", "text", "ecosystem", "name", "versions"),
    [
        # A yarn alias installs the real package, which osv-scanner names.
        (
            "yarn.lock",
            '"lodash@^4.17.21":\n  version "4.17.21"\n\n"foo@npm:lodash@4.17.20":\n'
            '  version "4.17.20"\n',
            "npm",
            "lodash",
            {"4.17.20", "4.17.21"},
        ),
        ("yarn.lock", '"@a/b@npm:@c/d@^1":\n  version "1.0.0"\n', "npm", "@c/d", {"1.0.0"}),
        # Yarn reads a quoted key the same way.
        ("yarn.lock", 'lodash@^4:\n  "version" "4.17.20"\n', "npm", "lodash", {"4.17.20"}),
        ("yarn.lock", '"lodash@npm:^4":\n  "version": 4.17.20\n', "npm", "lodash", {"4.17.20"}),
        # pip joins a line ending in a backslash with the next one.
        ("requirements.txt", "jinja2 \\\n    ==2.10\n", "PyPI", "jinja2", {"2.10"}),
        ("requirements.txt", "jinja2 \\\r\n==2.10\r\n", "PyPI", "jinja2", {"2.10"}),
        ("requirements.txt", "jinja2 (==2.10)\nflask (== 3.0) ; x\n", "PyPI", "flask", {"3"}),
        # An exact pin anywhere among the specifiers selects that version.
        ("requirements.txt", "jinja2>=2.0,==2.10\n", "PyPI", "jinja2", {"2.10"}),
        ("requirements.txt", "jinja2 (>=2.0, ==2.10) ; x\n", "PyPI", "jinja2", {"2.10"}),
        (
            "requirements.txt",
            "jinja2==2.10 --hash=sha256:ab\nj @ https://x/j.whl\n",
            "PyPI",
            "jinja2",
            {"2.10"},
        ),
        ("requirements.txt", "jinja2>=2.10\n", "PyPI", "jinja2", set()),
        # An npm alias entry installs the package its "name" holds, not the folder's name.
        (
            "package-lock.json",
            json.dumps({"packages": {"node_modules/foo": {"name": "bar", "version": "1.0.0"}}}),
            "npm",
            "foo",
            set(),
        ),
        (
            "package-lock.json",
            json.dumps({"packages": {"node_modules/foo": {"name": "bar", "version": "1.0.0"}}}),
            "npm",
            "bar",
            {"1.0.0"},
        ),
    ],
)
def test_lockfile_reader_follows_aliases_and_continuations(
    file: str, text: str, ecosystem: str, name: str, versions: set[str]
) -> None:
    assert pinned_versions(file, text, ecosystem, name) == versions


def test_requirements_are_read_in_linear_time_on_long_runs_of_spaces(tmp_path: Path) -> None:
    import time

    from assayly.packs.app._deps_reading import declarations

    text = "a" + " " * 200_000 + "b\n"
    _write(tmp_path, "requirements.txt", text)
    started = time.monotonic()
    pinned_versions("requirements.txt", text, "PyPI", "a")
    list(declarations(tmp_path))
    assert time.monotonic() - started < 15  # quadratic: minutes


def test_deeply_nested_lockfile_is_unreadable_not_a_crash(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    nested = "[" * 100_000 + "]" * 100_000
    text = '{"packages": {"node_modules/lodash": {"version": "4.17.20"}}, "x": ' + nested + "}"
    with pytest.raises(ValueError):
        pinned_versions("package-lock.json", text, "npm", "lodash")

    online = config.model_copy(update={"allow_network": True})
    runner = _OsvThenPython(_osv_report(online.target, "package-lock.json", text, "4.17.20"))
    report = run_checks(online, clock, runner, OsvScannerCheck())

    assert len(report.findings) == 1 and report.proof_tests == []


def _osv_report(target: Path, file: str, text: str, version: str) -> dict[str, Any]:
    _write(target, file, text)
    return {
        "results": [
            {
                "source": {"path": (target / file).as_posix(), "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "lodash", "version": version, "ecosystem": "npm"},
                        "groups": [{"ids": ["GHSA-0000-0000-0001"], "max_severity": "7.5"}],
                        "vulnerabilities": [{"id": "GHSA-0000-0000-0001"}],
                    }
                ],
            }
        ]
    }


class _OsvThenPython(FakeRunner):
    """Answers osv-scanner with a canned report and runs everything else (the proofs) for real."""

    def __init__(self, report: dict[str, Any]) -> None:
        super().__init__(installed={"osv-scanner": "osv-scanner version: 2.7.1"})
        self.report = report

    def run(self, args: Any, **kwargs: Any) -> ProcessResult:
        if args and args[0] == "osv-scanner":
            return ProcessResult(tuple(args), 1, json.dumps(self.report), "")
        return RUNNER.run(args, **kwargs)


@pytest.mark.parametrize(
    ("file", "text", "version", "proved"),
    [
        (
            "package-lock.json",
            json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}}),
            "4.17.20",
            True,
        ),
        # The reader cannot see that version: a proof would pass at once, so there is none.
        (
            "package-lock.json",
            json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.21"}}}),
            "4.17.20",
            False,
        ),
        ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n", "4.17.20", False),  # format not read
    ],
)
def test_osv_findings_get_a_proof_when_the_lockfile_can_be_read(
    config: RunConfig,
    clock: Iterator[datetime],
    file: str,
    text: str,
    version: str,
    proved: bool,
) -> None:
    online = config.model_copy(update={"allow_network": True})
    runner = _OsvThenPython(_osv_report(online.target, file, text, version))

    report = run_checks(online, clock, runner, OsvScannerCheck())

    assert len(report.findings) == 1
    assert [t.fails_before_fix for t in report.proof_tests] == ([True] if proved else [])


def test_a_manifest_replaced_by_a_link_is_an_error_not_a_fix(tmp_path: Path) -> None:
    _write(tmp_path, "manifest.json", _package_json(**{"ghost-lib": "1"}))
    try:
        (tmp_path / "package.json").symlink_to(tmp_path / "manifest.json")
    except OSError:
        pytest.skip("symlinks cannot be created here")

    assert _outcome(tmp_path, "dependency_removed", **DEP) is Outcome.ERROR


def test_verify_accepts_a_fix_that_deletes_one_of_the_manifests(tmp_path: Path) -> None:
    target, out = tmp_path / "t", tmp_path / "out"
    _write(target, "package.json", _package_json(**{"ghost-lib": "1"}))
    _write(target, "web/package.json", _package_json(**{"ghost-lib": "1", "react": "1"}))
    http = FakeHttp({f"{NPM}ghost-lib": 404})
    storage = LocalStorage(out)
    config = RunConfig(target=target, output_dir=out, allow_network=True)
    report = run_audit(
        config,
        checks={"app.deps-exist": DependencyExistenceCheck(http=http, retry_delay=0)},
        runner=RUNNER,
        storage=storage,
        reporters=[JsonReporter()],
    ).report
    assert [t.fails_before_fix for t in report.proof_tests] == [True]

    # The fix: the first manifest goes away, the second one drops the dependency.
    (target / "package.json").unlink()
    _write(target, "web/package.json", _package_json(react="1"))
    [result] = verify_run(storage.run_dir(config.tenant_id, report.run_id), target, RUNNER, 60)

    assert result.verdict is Verdict.REMOVED
