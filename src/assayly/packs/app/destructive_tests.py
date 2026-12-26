"""Tests that destroy data on whatever server the environment points to.

A test that runs ``DROP``, ``TRUNCATE`` or ``metadata.drop_all()`` through the application's own
connection settings is safe only while those settings name a throwaway database. Run in a shell
where ``DATABASE_URL`` points to a shared or production server, it empties that server.

Test files in Python, JavaScript and TypeScript are parsed (nothing is imported or run), each
together with the ``conftest.py`` files above it, or its helpers and the setup files of its test
runner. A file is reported, for review, when it destroys data, itself or through a function
of the project it calls, its connection follows the environment, and nothing it can be seen to do
ties the target to a local or test database. See
``docs/app-test-isolation.md`` for what counts as each.
"""

from __future__ import annotations

from typing import ClassVar

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.app._isolation_judging import (
    Project,
    environment_source,
    only_sqlite,
    shared,
    test_settings,
    through_calls,
    throwaway,
    undone,
)
from assayly.packs.app._isolation_records import Module

TOOL = ToolInfo(name="assayly", version=__version__)
_MAX_LOCATIONS = 20


class TestIsolationCheck(Check):
    __test__ = False  # not a pytest class
    id = "app.test-isolation"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "Tests that can destroy shared data"
    description: ClassVar[str] = (
        "Reports Python, JavaScript and TypeScript tests that drop or empty database objects "
        "through connection settings taken from the environment, with no sign of a local or "
        "test-only target."
    )
    reports_inputs: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        project = Project(ctx.target)
        findings: list[Finding] = []
        unread = list(project.unread)
        for find in (project.tests, project.helpers):  # helpers are known once tests are read
            for rel in find():
                ctx.note_input(rel)
                if not project.worth_reading(rel):
                    continue
                module = project.module(rel)
                if module is None or (module.broken and not module.destroys):
                    unread.append(rel)
                    continue
                finding = _judge(ctx, project, rel, module)
                if finding is not None:
                    findings.append(finding)
        if unread:
            findings.append(_incomplete(ctx, unread))
        return findings


def _judge(ctx: CheckContext, project: Project, rel: str, module: Module) -> Finding | None:
    """A finding when what the file destroys, or has destroyed, can be on a shared server."""
    unit = [module, *filter(None, map(project.module, project.around(rel)))]
    imports = set().union(*(part.imports for part in unit))
    if (
        any(part.guarded or part.sets_target or part.literal_target for part in unit)
        or any(part.throwaway or part.own_database for part in unit)
        or project.test_command(rel)
        or project.test_file(rel, unit)
        or project.speaks_of_test_database(rel)
        or test_settings(unit)
        or throwaway(imports)
    ):
        return None
    created = set().union(*(part.created for part in unit))
    rolled_back = undone(unit)
    destroys = [found for found in shared(module.destroys, created) if found[0] not in rolled_back]
    # Says nothing about a function of the application, which may connect by itself.
    sqlite = only_sqlite(project, unit)
    source = environment_source(project, unit, imports) if destroys and not sqlite else None
    if source is not None:
        does = f"runs {', '.join(sorted({action for _, action in destroys}))}"
        lines = sorted({line for line, _ in destroys})
    else:
        source, does, lines = through_calls(project, unit, created, sqlite)
    if source is None:
        return None
    setup = "setup files" if module.script else "conftest.py"
    return ctx.finding(
        rule_id="destructive-test-on-shared-settings",
        title="Test destroys data on the server the environment points to",
        message=(
            f"{rel} {does} on a connection that follows {source}. Nothing in "
            f"the test or its {setup} limits it to a local or test database, so running it "
            "where those settings name a shared server destroys data there."
        ),
        severity=Severity.MEDIUM,
        tool=TOOL,
        locations=[Location(path=rel, start_line=n, end_line=n) for n in lines[:_MAX_LOCATIONS]],
        remediation=(
            "Give tests settings of their own (for example TEST_DATABASE_URL), and stop the run "
            "when the host is not local or the database is not a test one. Use credentials "
            "without rights to drop or truncate in shared environments."
        ),
    )


def _incomplete(ctx: CheckContext, unread: list[str]) -> Finding:
    shown = ", ".join(unread[:10]) + (" ..." if len(unread) > 10 else "")
    return ctx.finding(
        rule_id="test-files-unreadable",
        title="Some test files could not be read",
        message=(f"{len(unread)} test file(s) or folder(s) could not be read or parsed: {shown}."),
        severity=Severity.INFO,
        tool=TOOL,
        locations=[Location(path=rel) for rel in unread[:_MAX_LOCATIONS]],
        remediation="Review these files by hand, or fix their syntax.",
    )
