"""Declared dependencies that do not exist in the public registry ("hallucinated" packages).

AI coding tools sometimes add imports of packages that were never published. Anyone can later
register such a name and ship code that the project then installs. This check looks every declared
npm and PyPI dependency up in the public registry, so it sends package names to third parties and
needs ``allow_network``.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import ClassVar, Protocol
from urllib.parse import quote

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.app._deps_reading import (
    Declaration,
    Ecosystem,
    declarations,
    maybe_private,
    normalise_pypi,
)
from assayly.packs.app._tools import ToolError, cwe

TOOL = ToolInfo(name="assayly", version=__version__)


class HttpClient(Protocol):
    def status(self, url: str) -> int:
        """HTTP status of a HEAD request. Raises OSError when the registry cannot be reached."""
        ...


@dataclass(frozen=True)
class UrllibHttpClient:
    """HEAD requests without proxy settings from the environment (the library never reads it)."""

    timeout: float = 15.0

    def status(self, url: str) -> int:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(  # noqa: S310 - fixed https registry URLs only
            url, method="HEAD", headers={"User-Agent": f"assayly/{__version__}"}
        )
        try:
            with opener.open(request, timeout=self.timeout) as response:
                return int(response.status)
        except urllib.error.HTTPError as exc:
            return int(exc.code)


def registry_url(ecosystem: Ecosystem, name: str) -> str:
    if ecosystem == "npm":
        return f"https://registry.npmjs.org/{quote(name, safe='@')}"
    return f"https://pypi.org/pypi/{quote(normalise_pypi(name))}/json"


class DependencyExistenceCheck(Check):
    id = "app.deps-exist"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "Dependencies missing from the public registry"
    description = (
        "Looks up every npm and PyPI dependency declared in package.json, requirements*.txt and "
        "pyproject.toml in the public registry. Sends package names to npm and PyPI."
    )
    needs_network: ClassVar[bool] = True
    reports_inputs: ClassVar[bool] = True

    def __init__(
        self, http: HttpClient | None = None, workers: int = 8, retry_delay: float = 2.0
    ) -> None:
        self.http = http or UrllibHttpClient()
        self.workers = workers
        self.retry_delay = retry_delay

    def run(self, ctx: CheckContext) -> list[Finding]:
        grouped: dict[tuple[Ecosystem, str], list[Declaration]] = {}
        unreadable: list[str] = []
        unwalked: list[str] = []
        for decl in declarations(ctx.target, unreadable, unwalked):
            ctx.note_input(decl.path)
            key = (
                decl.ecosystem,
                decl.name if decl.ecosystem == "npm" else normalise_pypi(decl.name),
            )
            grouped.setdefault(key, []).append(decl)
        urls = [registry_url(eco, name) for eco, name in grouped]
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            statuses = list(pool.map(self._status, urls))
        findings: list[Finding] = []
        for decls, url, status in zip(grouped.values(), urls, statuses, strict=True):
            if status != 404:
                continue
            # One lookup per name, but each declaration keeps its own registry context: a private
            # index in one project must not soften the finding for a project using the public one.
            public = [d for d in decls if not maybe_private(d)]
            private = [d for d in decls if maybe_private(d)]
            if public:
                findings.append(self._finding(ctx, public, url, maybe_private=False))
            if private:
                findings.append(self._finding(ctx, private, url, maybe_private=True))
        for path in unreadable:
            ctx.note_input(path)
        findings += [self._unreadable(ctx, Location(path=path)) for path in unreadable]
        if unwalked:
            findings.append(self._unwalked(ctx, sorted(set(unwalked))))
        return findings

    def _status(self, url: str) -> int:
        """200 or 404; anything else is retried once and then fails the check, never a finding."""
        for attempt in range(2):
            if attempt:
                time.sleep(self.retry_delay)  # registries answer bursts with 429 or 503
            try:
                status = self.http.status(url)
            except OSError as exc:
                raise ToolError(f"cannot reach {url}: {exc}") from exc
            if status in (200, 404):
                return status
        raise ToolError(f"unexpected HTTP {status} from {url}")

    @staticmethod
    def _unreadable(ctx: CheckContext, where: Location) -> Finding:
        # Not a pass: the dependencies in this file were not checked at all.
        return ctx.finding(
            rule_id="manifest-not-readable",
            title=f"Dependency manifest {where.path} could not be parsed",
            message=f"{where.path} is not valid, so its dependencies were not looked up.",
            severity=Severity.LOW,
            tool=TOOL,
            locations=[where],
            remediation="Fix the file syntax and run the audit again.",
        )

    @staticmethod
    def _unwalked(ctx: CheckContext, folders: list[str]) -> Finding:
        # Not a pass either: manifests in these folders were never seen.
        named = ["the target folder itself" if f == "." else f for f in folders]
        shown = ", ".join(named[:10]) + (" ..." if len(folders) > 10 else "")
        return ctx.finding(
            rule_id="folder-not-readable",
            title="Some folders could not be read",
            message=f"{len(folders)} folder(s) could not be listed, so manifests in them were "
            f"not looked up: {shown}.",
            severity=Severity.LOW,
            tool=TOOL,
            locations=_folder_locations(folders[:10]),
            remediation="Give the audit read access to these folders and run it again.",
        )

    @staticmethod
    def _finding(
        ctx: CheckContext, decls: list[Declaration], url: str, *, maybe_private: bool
    ) -> Finding:
        first = decls[0]
        locations = [_location(d) for d in decls]
        message = (
            f"{first.name} is declared as a {first.ecosystem} dependency but the public registry "
            f"has no package with that name ({url} returned 404)."
        )
        if maybe_private:
            # A private registry or npm scope can legitimately host it: no claim without review.
            return ctx.finding(
                rule_id="dependency-not-in-registry",
                title=f"Dependency {first.name} not found in the public registry",
                message=message
                + " It may come from a private registry or a local project; confirm its source.",
                severity=Severity.MEDIUM,
                tool=TOOL,
                locations=locations,
                classifications=[cwe(1357)],
                remediation="Confirm the package source, or remove the dependency.",
            )
        finding = ctx.finding(
            rule_id="dependency-not-in-registry",
            title=f"Dependency {first.name} does not exist in the public registry",
            message=message
            + " Anyone can publish a package under this name and it would then be installed.",
            severity=Severity.HIGH,
            tool=TOOL,
            locations=locations,
            evidence=[
                ctx.evidence(f"HEAD {url} returned HTTP 404", location=locations[0]),
            ],
            classifications=[cwe(1357)],
            remediation=(
                "Remove the dependency or replace it with the package that was intended; check "
                "imports that rely on it."
            ),
        )
        return ctx.add_proof(
            finding,
            "dependency_removed",
            ecosystem=first.ecosystem,
            name=first.name,
            file=first.path,
            files=sorted({d.path for d in decls}),
        )


def _location(decl: Declaration) -> Location:
    return Location(path=decl.path, start_line=decl.line, end_line=decl.line)


def _folder_locations(folders: list[str]) -> list[Location]:
    """Locations of the folders a report can name: the target itself and names a portable path
    cannot hold (a ':' or '\\' on Linux or macOS) are left to the message."""
    locations = []
    for folder in folders:
        try:
            locations.append(Location(path=folder))
        except ValueError:
            continue
    return locations
