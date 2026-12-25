"""Check a published release: its image tags, its signed attestations and the advisories on it.

    python scripts/check_release.py 0.4.3            # the images of that version
    python scripts/check_release.py 0.4.3 --latest   # also: `latest` and `full` name that version

For the slim and the full image of the version it checks that

- the tag exists in the registry, and with --latest that the moving tag names the same image;
- the build provenance verifies for that image, was signed by the release workflow started on the
  version's tag at the commit the tag names, and names that commit as its source; the same
  verification against another tag is refused (otherwise the first one proves nothing);
- the SBOM attestation verifies the same way, tag and commit included;
- no package in the SBOM has an advisory (OSV) that was published more than --max-age-days ago and
  has a fixed version.

Exits with 1 when a check fails, and also when one could not be made: a package it cannot name to
OSV, an empty SBOM and a failed request all count as failures, not as nothing found.

Limits: OSV is asked by package and version, so software that is not a package in the SBOM is not
covered (CPython itself in the base image, for one). An advisory without a fixed version never
fails the check, however old it is.

A development script, not part of the package. It needs the GitHub CLI (`gh`) for the attestations
and reads its credentials from the environment, as `gh` does.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO = "kinhdx/assayly"
SPDX = "https://spdx.dev/Document/v2.3"
OSV = "https://api.osv.dev/v1"
MAX_AGE_DAYS = 45
_BATCH = 300
_MANIFESTS = (
    "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, "
    "application/vnd.docker.distribution.manifest.list.v2+json, "
    "application/vnd.docker.distribution.manifest.v2+json"
)
# What `gh attestation verify` says when the attestation is sound but names another tag.
_OTHER_REF = "expected SourceRepositoryRef"
# A tag no release has: the verification against it must be refused.
_NO_SUCH_TAG = "refs/tags/v0.0.0-not-a-release"

Fetch = Callable[[str, Any], Any]  # (url, JSON body or None) -> decoded JSON answer
Run = Callable[[Sequence[str]], "Done"]


class CheckError(Exception):
    """A check that could not be made. It fails the run like a check that failed."""


@dataclass(frozen=True)
class Done:
    code: int
    out: str
    err: str


@dataclass(frozen=True, order=True)
class Package:
    ecosystem: str
    name: str
    version: str


@dataclass(frozen=True, order=True)
class Overdue:
    """An advisory that has a fixed version and is older than the limit."""

    advisory: str
    package: Package
    days: int
    fixed: tuple[str, ...]


# --- the SBOM ------------------------------------------------------------------------------------

_PURL = re.compile(
    r"pkg:(?P<type>[^/]+)/(?P<name>[^?@#]+)@(?P<version>[^?#]+)(?:\?(?P<query>[^#]*))?"
)


def packages(sbom: Mapping[str, Any]) -> set[Package]:
    """The packages of an SPDX document as OSV names them. Raises for one it cannot name."""
    found, unnamed = named(sbom)
    if unnamed:
        raise CheckError(_unnamed(unnamed))
    if not found:
        raise CheckError("the SBOM names no package")
    return found


def named(sbom: Mapping[str, Any]) -> tuple[set[Package], list[str]]:
    """The packages OSV can be asked about, and the entries it cannot be asked about.

    Two entries are known not to be packages OSV has: the image itself, and the Python interpreter
    of the base image (see the limits at the top).
    """
    found: set[Package] = set()
    unnamed: list[str] = []
    for entry in sbom.get("packages", []):
        locators = [
            str(ref.get("referenceLocator", ""))
            for ref in entry.get("externalRefs", [])
            if ref.get("referenceType") == "purl"
        ]
        if not locators:
            unnamed.append(f"{entry.get('name')} {entry.get('versionInfo')} (no package URL)")
        for locator in locators:
            if locator.startswith(("pkg:oci/", "pkg:generic/python@")):
                continue
            package = _package(locator)
            if package is None:
                unnamed.append(locator)
            else:
                found.add(package)
    return found, unnamed


def _unnamed(unnamed: Sequence[str]) -> str:
    return f"{len(unnamed)} package(s) cannot be named to OSV: {sorted(set(unnamed))[:5]}"


def _package(locator: str) -> Package | None:
    match = _PURL.fullmatch(locator)
    if match is None:
        return None
    kind = match["type"]
    name = urllib.parse.unquote(match["name"])
    version = urllib.parse.unquote(match["version"])
    query = dict(urllib.parse.parse_qsl(match["query"] or ""))
    if kind == "pypi":
        return Package("PyPI", name, version)
    if kind == "golang":
        # The Go standard library is `stdlib` with a version such as go1.27.5.
        return Package("Go", name, version.removeprefix("go") if name == "stdlib" else version)
    if kind == "deb":
        # The distro is debian-13 or debian-13.8; advisories are filed per major release.
        distro = re.fullmatch(r"debian-(\d+)(?:\.\d+)?", query.get("distro", ""))
        if distro is None or not name.startswith("debian/"):
            return None
        # Debian advisories are filed under the source package.
        source, _, source_version = query.get("upstream", name.removeprefix("debian/")).partition(
            "@"
        )
        return Package(f"Debian:{distro[1]}", source, source_version or version)
    return None


# --- advisories ----------------------------------------------------------------------------------


def overdue(
    found: Iterable[Package], fetch: Fetch, today: datetime.date, max_age_days: int = MAX_AGE_DAYS
) -> list[Overdue]:
    """Advisories on the packages that have a fixed version and are older than the limit."""
    hits = _advisories(sorted(found), fetch)
    with ThreadPoolExecutor(8) as pool:
        documents = list(pool.map(lambda name: fetch(f"{OSV}/vulns/{name}", None), sorted(hits)))
    late: list[Overdue] = []
    for name, document in zip(sorted(hits), documents, strict=True):
        if document.get("id") != name and name not in document.get("aliases", []):
            raise CheckError(f"OSV answered for {document.get('id')!r} when asked for {name}")
        if document.get("withdrawn"):
            continue
        published = datetime.date.fromisoformat(str(document["published"])[:10])
        days = (today - published).days
        if days <= max_age_days:
            continue
        for package in sorted(hits[name]):
            fixed = _fixed(document, package)
            if fixed:
                late.append(Overdue(name, package, days, fixed))
    return sorted(late)


def _advisories(found: Sequence[Package], fetch: Fetch) -> dict[str, set[Package]]:
    """Advisory id -> the packages it affects at their version."""
    hits: dict[str, set[Package]] = {}
    # (package, page token): a long answer comes in pages.
    asked: list[tuple[Package, str]] = [(package, "") for package in found]
    while asked:
        batch, asked = asked[:_BATCH], asked[_BATCH:]
        queries = [
            {
                "package": {"ecosystem": package.ecosystem, "name": package.name},
                "version": package.version,
                **({"page_token": token} if token else {}),
            }
            for package, token in batch
        ]
        results = fetch(f"{OSV}/querybatch", {"queries": queries}).get("results")
        if not isinstance(results, list) or len(results) != len(batch):
            raise CheckError("OSV did not answer every query")
        for (package, _), result in zip(batch, results, strict=True):
            for advisory in result.get("vulns", []):
                hits.setdefault(str(advisory["id"]), set()).add(package)
            if result.get("next_page_token"):
                asked.append((package, str(result["next_page_token"])))
    return hits


def _fixed(document: Mapping[str, Any], package: Package) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                str(event["fixed"])
                for affected in document.get("affected", [])
                if affected.get("package", {}).get("ecosystem") == package.ecosystem
                and affected.get("package", {}).get("name") == package.name
                for span in affected.get("ranges", [])
                for event in span.get("events", [])
                if "fixed" in event
            }
        )
    )


# --- the registry and the attestations -----------------------------------------------------------


def digest(image: str, tag: str) -> str:
    """Digest of a tag in the registry, read without credentials as any user would."""
    host, _, path = image.partition("/")
    token = _get(f"https://{host}/token?scope=repository:{path}:pull")
    request = urllib.request.Request(
        f"https://{host}/v2/{path}/manifests/{tag}",
        method="HEAD",
        headers={"Authorization": f"Bearer {json.loads(token)['token']}", "Accept": _MANIFESTS},
    )
    for attempt in range(4):
        try:
            with urllib.request.urlopen(request, timeout=20) as answer:  # noqa: S310
                found = answer.headers.get("Docker-Content-Digest", "")
            break
        except urllib.error.HTTPError as error:
            raise CheckError(f"{image}:{tag} is not in the registry (HTTP {error.code})") from error
        except OSError as error:
            if attempt == 3:
                raise CheckError(f"{image}:{tag}: no answer from the registry: {error}") from error
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", found):
        raise CheckError(f"{image}:{tag}: the registry gave no digest")
    return found


def attestation(
    run: Run, image: str, found: str, repo: str, ref: str, commit: str, predicate: str = ""
) -> Mapping[str, Any]:
    """The verified statement of an image's attestation, signed by the release workflow started
    on `ref` at `commit`."""
    if not commit:
        raise CheckError("the commit of the tag is not known, so nothing ties the image to it")
    command = _verify(image, found, repo, ref, commit, predicate)
    done = _retried(run, command, lambda result: result.code == 0)
    kind = "SBOM" if predicate else "provenance"
    if done.code != 0:
        raise CheckError(f"the {kind} of {image}@{found[:19]} does not verify: {_last(done.err)}")
    control = _retried(
        run,
        _verify(image, found, repo, _NO_SUCH_TAG, commit, predicate),
        lambda result: result.code != 0 and _OTHER_REF in result.err,
    )
    if control.code == 0 or _OTHER_REF not in control.err:
        raise CheckError(
            f"the {kind} of {image}@{found[:19]} was not refused for another tag: "
            f"{_last(control.err) or 'it verified'}"
        )
    statement: Mapping[str, Any] = json.loads(done.out)[0]["verificationResult"]["statement"]
    subjects = {f"sha256:{subject['digest']['sha256']}" for subject in statement["subject"]}
    if subjects != {found}:
        raise CheckError(f"the {kind} is about {sorted(subjects)}, not {found}")
    return statement


def _verify(image: str, found: str, repo: str, ref: str, commit: str, predicate: str) -> list[str]:
    command = ["gh", "attestation", "verify", f"oci://{image}@{found}", "--repo", repo]
    command += ["--signer-workflow", f"{repo}/.github/workflows/release.yml"]
    # The ref alone is not enough: a tag can be moved after the release.
    command += ["--source-ref", ref, "--source-digest", commit, "--format", "json"]
    return command + (["--predicate-type", predicate] if predicate else [])


def _retried(run: Run, command: Sequence[str], settled: Callable[[Done], bool]) -> Done:
    done = run(command)
    for _ in range(3):
        if settled(done) or _OTHER_REF in done.err:
            break
        done = run(command)
    return done


def _last(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1][:300] if lines else ""


def built_from(statement: Mapping[str, Any]) -> str:
    """The commit a provenance statement says the image was built from."""
    try:
        sources = statement["predicate"]["buildDefinition"]["resolvedDependencies"]
        return str(sources[0]["digest"]["gitCommit"])
    except (KeyError, IndexError, TypeError) as error:
        raise CheckError("the provenance names no commit") from error


def tag_commit(run: Run, repo: str, version: str) -> str:
    done = _retried(
        run,
        ["gh", "api", f"repos/{repo}/commits/v{version}", "--jq", ".sha"],
        lambda result: result.code == 0,
    )
    commit = done.out.strip()
    if done.code != 0 or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise CheckError(f"no commit for the tag v{version}: {_last(done.err)}")
    return commit


# --- the run -------------------------------------------------------------------------------------


def check(
    version: str,
    *,
    latest: bool,
    run: Run,
    fetch: Fetch,
    today: datetime.date,
    read_digest: Callable[[str, str], str] = digest,
    repo: str = REPO,
    max_age_days: int = MAX_AGE_DAYS,
    out: Path | None = None,
    say: Callable[[str], None] = print,
) -> list[str]:
    """Check both images of a version. Returns the failures, one line each; empty when all hold."""
    image = f"ghcr.io/{repo}"
    failures: list[str] = []

    def attempt(what: str, step: Callable[[], str]) -> bool:
        try:
            say(f"ok    {what}: {step()}")
        except CheckError as error:
            failures.append(f"{what}: {error}")
            say(f"FAIL  {what}: {error}")
            return False
        return True

    commit = ""

    def read_commit() -> str:
        nonlocal commit
        commit = tag_commit(run, repo, version)
        return commit

    def image_checks(kind: str, tag: str, moving: str) -> None:
        found = ""
        sbom: Mapping[str, Any] = {}

        def read_tag() -> str:
            nonlocal found
            found = read_digest(image, tag)
            return found

        def same_as_moving() -> str:
            other = read_digest(image, moving)
            if other != found:
                raise CheckError(f"it names {other}, the version's image is {found}")
            return "names the version's image"

        def provenance() -> str:
            ref = f"refs/tags/v{version}"
            built = built_from(attestation(run, image, found, repo, ref, commit))
            if built != commit:
                raise CheckError(
                    f"built from {built}, the tag is at {commit or 'an unknown commit'}"
                )
            return f"release workflow on v{version}, commit {built[:7]}; refused for another tag"

        def read_sbom() -> str:
            nonlocal sbom
            statement = attestation(run, image, found, repo, f"refs/tags/v{version}", commit, SPDX)
            sbom = statement["predicate"]
            if out is not None:
                out.mkdir(parents=True, exist_ok=True)
                text = json.dumps(sbom, indent=1, sort_keys=True)
                (out / f"{kind}.spdx.json").write_text(text, encoding="utf-8", newline="\n")
            return f"{len(sbom.get('packages', []))} SPDX packages; refused for another tag"

        def advisories() -> str:
            # Entries that cannot be asked about fail the check, and the others are still asked
            # about: the advisories are what a maintainer needs to see.
            asked, unnamed = named(sbom)
            problems = [_unnamed(unnamed)] if unnamed else []
            if not asked:
                problems.append("the SBOM names no package")
            late = overdue(asked, fetch, today, max_age_days) if asked else []
            if late:
                problems.append(
                    f"{len(late)} advisory match(es) with a fix, older than {max_age_days} days:"
                    + "".join(
                        f"\n        {item.advisory} ({item.days} days) {item.package.ecosystem} "
                        f"{item.package.name} {item.package.version}, "
                        f"fixed in {', '.join(item.fixed)}"
                        for item in late
                    )
                )
            if problems:
                raise CheckError("; ".join(problems))
            return f"{len(asked)} packages asked, none with a fix older than {max_age_days} days"

        if not attempt(f"{kind} image {image}:{tag}", read_tag):
            return
        if latest:
            attempt(f"{kind} tag {moving}", same_as_moving)
        attempt(f"{kind} provenance", provenance)
        if attempt(f"{kind} SBOM", read_sbom):
            attempt(f"{kind} advisories", advisories)

    attempt(f"tag v{version}", read_commit)
    image_checks("slim", version, "latest")
    image_checks("full", f"{version}-full", "full")
    return failures


def _get(url: str, body: Any = None) -> str:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(  # noqa: S310 - https URLs written in this file
        url, data, {"Content-Type": "application/json"}
    )
    error: Exception = CheckError("not asked")
    for _ in range(4):
        try:
            with urllib.request.urlopen(request, timeout=30) as answer:  # noqa: S310
                return str(answer.read().decode("utf-8"))
        except (OSError, ValueError) as caught:
            error = caught
    raise CheckError(f"no answer from {url.split('?')[0]}: {error}")


def _fetch(url: str, body: Any) -> Any:
    try:
        return json.loads(_get(url, body))
    except ValueError as error:
        raise CheckError(f"{url}: the answer is not JSON") from error


def _run(command: Sequence[str]) -> Done:
    try:
        done = subprocess.run(  # noqa: S603 - a fixed command, no shell
            list(command), capture_output=True, text=True, encoding="utf-8", timeout=120
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return Done(1, "", str(error))
    return Done(done.returncode, done.stdout, done.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("version", help="released version, such as 0.4.3")
    parser.add_argument(
        "--latest", action="store_true", help="also: `latest` and `full` name this version"
    )
    parser.add_argument("--max-age-days", type=int, default=MAX_AGE_DAYS)
    parser.add_argument("--repo", default=REPO)
    parser.add_argument("--out", type=Path, help="folder to keep the verified SBOMs in")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        parser.error(f"not a version: {args.version}")
    failures = check(
        args.version,
        latest=args.latest,
        run=_run,
        fetch=_fetch,
        today=datetime.datetime.now(datetime.UTC).date(),
        repo=args.repo,
        max_age_days=args.max_age_days,
        out=args.out,
        say=lambda line: print(line, flush=True),
    )
    print(f"\n{len(failures)} failure(s)" if failures else "\nall checks hold")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
