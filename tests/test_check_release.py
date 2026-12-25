"""The check of a published release (scripts/check_release.py), with the registry, the GitHub CLI
and OSV replaced by fakes."""

from __future__ import annotations

import datetime
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import check_release
import pytest
from check_release import CheckError, Done, Overdue, Package

TODAY = datetime.date(2026, 6, 30)
COMMIT = "a" * 40
SLIM = "sha256:" + "1" * 64
FULL = "sha256:" + "2" * 64
OTHER = "sha256:" + "3" * 64
REQUESTS = Package("PyPI", "requests", "2.0.0")


def _sbom(*locators: str) -> dict[str, Any]:
    return {
        "packages": [
            {"externalRefs": [{"referenceType": "purl", "referenceLocator": locator}]}
            for locator in locators
        ]
    }


def _days_ago(days: int) -> str:
    return (TODAY - datetime.timedelta(days=days)).isoformat() + "T00:00:00Z"


def _advisory(
    name: str, days: int, *, fixed: str | None = "2.0.1", package: Package = REQUESTS, **more: Any
) -> dict[str, Any]:
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {
        "id": name,
        "published": _days_ago(days),
        "affected": [
            {
                "package": {"ecosystem": package.ecosystem, "name": package.name},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
        **more,
    }


class FakeOsv:
    """Answers querybatch from `on` (package -> advisory ids) and vulns from `documents`."""

    def __init__(self, documents: Sequence[dict[str, Any]], on: dict[Package, list[str]]) -> None:
        self.documents = {document["id"]: document for document in documents}
        self.on = on
        self.asked: list[dict[str, Any]] = []

    def __call__(self, url: str, body: Any) -> Any:
        if url.endswith("/querybatch"):
            self.asked += body["queries"]
            return {
                "results": [
                    {"vulns": [{"id": name} for name in self.on.get(self._asked_about(query), [])]}
                    for query in body["queries"]
                ]
            }
        return self.documents[url.rsplit("/", 1)[1]]

    @staticmethod
    def _asked_about(query: dict[str, Any]) -> Package:
        package = query["package"]
        return Package(package["ecosystem"], package["name"], query["version"])


# --- packages ------------------------------------------------------------------------------------


def test_packages_are_named_as_osv_names_them() -> None:
    sbom = _sbom(
        "pkg:pypi/requests@2.0.0",
        "pkg:golang/stdlib@go1.27.5",
        "pkg:golang/github.com/example/tool@v1.2.3",
        "pkg:deb/debian/libssl3t64@3.5.1-1?arch=amd64&distro=debian-13.8&upstream=openssl",
        "pkg:deb/debian/libc6@2.41-12?arch=amd64&distro=debian-13&upstream=glibc%402.41-12",
        "pkg:deb/debian/tar@1.35%2Bdfsg-3.1?arch=amd64&distro=debian-13",
    )

    assert check_release.packages(sbom) == {
        REQUESTS,
        Package("Go", "stdlib", "1.27.5"),
        Package("Go", "github.com/example/tool", "v1.2.3"),
        Package("Debian:13", "openssl", "3.5.1-1"),
        Package("Debian:13", "glibc", "2.41-12"),
        Package("Debian:13", "tar", "1.35+dfsg-3.1"),
    }


def test_the_image_and_the_interpreter_are_not_packages() -> None:
    sbom = _sbom(
        "pkg:pypi/requests@2.0.0",
        "pkg:generic/python@3.12.16",
        "pkg:oci/ghcr.io%2Fexample%2Fimage@sha256%3Aabc?arch=amd64",
    )

    assert check_release.packages(sbom) == {REQUESTS}


@pytest.mark.parametrize(
    "locator",
    [
        "pkg:npm/left-pad@1.0.0",  # an ecosystem this script does not ask about
        "pkg:generic/openssl@3.0.0",
        "pkg:deb/debian/tar@1.35?arch=amd64",  # no release to file it under
        "pkg:deb/ubuntu/tar@1.35?distro=ubuntu-24.04",
        "pkg:pypi/requests",  # no version
        "not a locator",
    ],
)
def test_a_package_that_cannot_be_asked_about_is_an_error(locator: str) -> None:
    with pytest.raises(CheckError, match="cannot be named"):
        check_release.packages(_sbom("pkg:pypi/requests@2.0.0", locator))


def test_an_entry_without_a_package_url_is_an_error() -> None:
    sbom = _sbom("pkg:pypi/requests@2.0.0")
    sbom["packages"].append({"name": "Simple Launcher", "versionInfo": "1.1.0.14"})
    sbom["packages"].append({"name": "other", "externalRefs": [{"referenceType": "cpe23Type"}]})

    with pytest.raises(
        CheckError, match=r"2 package\(s\) cannot be named.*Simple Launcher 1.1.0.14"
    ):
        check_release.packages(sbom)


@pytest.mark.parametrize("sbom", [{}, {"packages": []}, _sbom("pkg:generic/python@3.12.16")])
def test_an_sbom_without_packages_is_an_error(sbom: dict[str, Any]) -> None:
    with pytest.raises(CheckError, match="names no package"):
        check_release.packages(sbom)


# --- advisories ----------------------------------------------------------------------------------


def test_an_advisory_with_a_fix_fails_only_past_the_limit() -> None:
    osv = FakeOsv(
        [_advisory("A-45", 45), _advisory("A-46", 46, fixed="2.0.2")],
        {REQUESTS: ["A-45", "A-46"]},
    )

    assert check_release.overdue([REQUESTS], osv, TODAY, 45) == [
        Overdue("A-46", REQUESTS, 46, ("2.0.2",))
    ]
    assert osv.asked == [{"package": {"ecosystem": "PyPI", "name": "requests"}, "version": "2.0.0"}]


def test_advisories_without_a_fix_or_withdrawn_do_not_fail() -> None:
    other = Package("PyPI", "urllib3", "1.0")
    osv = FakeOsv(
        [
            _advisory("NO-FIX", 900, fixed=None),
            _advisory("WITHDRAWN", 900, withdrawn="2026-01-01T00:00:00Z"),
            # Fixed for another package of the same advisory, not for the one in the image.
            _advisory("ELSEWHERE", 900, package=other),
        ],
        {REQUESTS: ["NO-FIX", "WITHDRAWN", "ELSEWHERE"]},
    )

    assert check_release.overdue([REQUESTS], osv, TODAY, 45) == []


def test_a_fix_in_another_ecosystem_is_not_this_packages_fix() -> None:
    debian = Package("Debian:13", "requests", "2.0.0")
    osv = FakeOsv([_advisory("A", 900, package=debian)], {REQUESTS: ["A"], debian: ["A"]})

    assert check_release.overdue([REQUESTS], osv, TODAY, 45) == []
    assert check_release.overdue([debian], osv, TODAY, 45) == [
        Overdue("A", debian, 900, ("2.0.1",))
    ]
    assert osv.asked == [
        {"package": {"ecosystem": "PyPI", "name": "requests"}, "version": "2.0.0"},
        {"package": {"ecosystem": "Debian:13", "name": "requests"}, "version": "2.0.0"},
    ]


def test_an_advisory_on_another_version_or_ecosystem_is_not_asked_for() -> None:
    osv = FakeOsv(
        [_advisory("A", 900)],
        {Package("PyPI", "requests", "1.0.0"): ["A"], Package("Go", "requests", "2.0.0"): ["A"]},
    )

    assert check_release.overdue([REQUESTS], osv, TODAY, 45) == []


def test_a_long_answer_is_read_page_by_page() -> None:
    pages = {"": (["A"], "next"), "next": (["B"], "")}
    documents = {"A": _advisory("A", 100), "B": _advisory("B", 200)}

    def fetch(url: str, body: Any) -> Any:
        if not url.endswith("/querybatch"):
            return documents[url.rsplit("/", 1)[1]]
        results = []
        for query in body["queries"]:
            names, token = pages[query.get("page_token", "")]
            result: dict[str, Any] = {"vulns": [{"id": name} for name in names]}
            if token:
                result["next_page_token"] = token
            results.append(result)
        return {"results": results}

    late = check_release.overdue([REQUESTS], fetch, TODAY, 45)

    assert [item.advisory for item in late] == ["A", "B"]


@pytest.mark.parametrize("answer", [{}, {"results": []}, {"results": [{}, {}]}])
def test_an_answer_that_does_not_cover_every_query_is_an_error(answer: dict[str, Any]) -> None:
    with pytest.raises(CheckError, match="did not answer every query"):
        check_release.overdue([REQUESTS], lambda url, body: answer, TODAY, 45)


def test_an_answer_about_another_advisory_is_an_error() -> None:
    osv = FakeOsv([_advisory("A", 100)], {REQUESTS: ["A"]})
    osv.documents["A"] = _advisory("B", 100)

    with pytest.raises(CheckError, match="when asked for A"):
        check_release.overdue([REQUESTS], osv, TODAY, 45)


# --- attestations and the whole check ------------------------------------------------------------


class FakeGh:
    """`gh`: verifies an attestation only against the tag it was signed on."""

    def __init__(self, *, signed_on: str = "refs/tags/v1.2.3", commit: str = COMMIT) -> None:
        self.signed_on = signed_on
        self.signed_at = COMMIT  # the commit the release workflow ran at
        self.commit = commit  # the commit the provenance names as the source
        self.tag_commit = COMMIT
        self.subject: dict[str, str] = {}  # digest asked about -> digest the statement names
        self.sboms = {SLIM: _sbom("pkg:pypi/requests@2.0.0"), FULL: _sbom("pkg:pypi/idna@3.0")}
        self.accept_any_tag = False
        self.other_tag_answer = ""  # what a verification on another tag fails with
        self.down = False
        self.commands: list[list[str]] = []

    def __call__(self, command: Sequence[str]) -> Done:
        self.commands.append(list(command))
        if self.down:
            return Done(1, "", "connection reset")
        if command[1] == "api":
            return Done(0, self.tag_commit + "\n", "")
        digest = command[3].rsplit("@", 1)[1]
        ref = command[command.index("--source-ref") + 1]
        if command[command.index("--source-digest") + 1] != self.signed_at:
            return Done(1, "", "✗ verification failed\n\nexpected SourceRepositoryDigest to match")
        if command[command.index("--format") + 1] != "json":
            return Done(1, "", "the statement is printed only with --format json")
        if "--predicate-type" in command:
            kind = command[command.index("--predicate-type") + 1]
            if kind != "https://spdx.dev/Document/v2.3":
                return Done(1, "", f"no attestation of type {kind}")
        if ref != self.signed_on and self.other_tag_answer:
            return Done(1, "", self.other_tag_answer)
        if ref != self.signed_on and not self.accept_any_tag:
            return Done(1, "", f"✗ verification failed\n\nexpected SourceRepositoryRef to be {ref}")
        if "--predicate-type" in command:
            predicate: dict[str, Any] = self.sboms[digest]
        else:
            source = {"digest": {"gitCommit": self.commit}}
            predicate = {"buildDefinition": {"resolvedDependencies": [source]}}
        named = self.subject.get(digest, digest).removeprefix("sha256:")
        statement = {"subject": [{"digest": {"sha256": named}}], "predicate": predicate}
        return Done(0, json.dumps([{"verificationResult": {"statement": statement}}]), "")


TAGS = {"1.2.3": SLIM, "1.2.3-full": FULL, "latest": SLIM, "full": FULL}


def _check(
    gh: FakeGh,
    *,
    tags: dict[str, str] = TAGS,
    osv: Any = None,
    latest: bool = True,
    out: Path | None = None,
) -> tuple[list[str], list[str]]:
    said: list[str] = []

    def read_digest(image: str, tag: str) -> str:
        if tag not in tags:
            raise CheckError(f"{image}:{tag} is not in the registry (HTTP 404)")
        return tags[tag]

    failures = check_release.check(
        "1.2.3",
        latest=latest,
        run=gh,
        fetch=osv or FakeOsv([], {}),
        today=TODAY,
        read_digest=read_digest,
        repo="example/project",
        out=out,
        say=said.append,
    )
    return failures, said


def test_a_sound_release_has_no_failure(tmp_path: Path) -> None:
    gh = FakeGh()

    failures, said = _check(gh, out=tmp_path)

    assert failures == []
    assert len(said) == 11 and all(line.startswith("ok ") for line in said)
    assert json.loads((tmp_path / "full.spdx.json").read_text(encoding="utf-8")) == gh.sboms[FULL]
    verified = [command for command in gh.commands if command[1] == "attestation"]
    assert all(
        command[3]
        in (f"oci://ghcr.io/example/project@{SLIM}", f"oci://ghcr.io/example/project@{FULL}")
        and "example/project/.github/workflows/release.yml" in command
        for command in verified
    )
    # Two of each kind per image: the SBOM is asked for by its predicate type.
    assert sum("--predicate-type" in command for command in verified) == 4
    # Each of the four attestations is verified on the tag and must be refused on another.
    assert sorted(command[command.index("--source-ref") + 1] for command in verified) == (
        ["refs/tags/v0.0.0-not-a-release"] * 4 + ["refs/tags/v1.2.3"] * 4
    )


def test_an_old_advisory_with_a_fix_fails_the_image_that_has_the_package() -> None:
    osv = FakeOsv([_advisory("OLD", 46)], {REQUESTS: ["OLD"]})

    failures, _ = _check(FakeGh(), osv=osv)

    assert len(failures) == 1
    assert failures[0].startswith("slim advisories: 1 advisory match(es) with a fix")
    assert "OLD (46 days) PyPI requests 2.0.0, fixed in 2.0.1" in failures[0]


def test_a_moving_tag_on_another_image_fails() -> None:
    failures, _ = _check(FakeGh(), tags={**TAGS, "latest": OTHER})

    assert failures == [f"slim tag latest: it names {OTHER}, the version's image is {SLIM}"]


def test_moving_tags_are_checked_only_for_the_latest_release() -> None:
    failures, _ = _check(FakeGh(), tags={**TAGS, "latest": OTHER, "full": OTHER}, latest=False)

    assert failures == []


def test_a_missing_image_fails_and_the_other_is_still_checked() -> None:
    tags = {tag: found for tag, found in TAGS.items() if tag != "1.2.3"}

    failures, said = _check(FakeGh(), tags=tags)

    assert failures == [
        "slim image ghcr.io/example/project:1.2.3: ghcr.io/example/project:1.2.3 is not in the "
        "registry (HTTP 404)"
    ]
    assert any(line.startswith("ok    full advisories") for line in said)


def test_an_attestation_signed_on_another_tag_fails() -> None:
    failures, _ = _check(FakeGh(signed_on="refs/tags/v1.2.2"))

    assert [failure.split(":")[0] for failure in failures] == [
        "slim provenance",
        "slim SBOM",
        "full provenance",
        "full SBOM",
    ]
    assert all("does not verify" in failure for failure in failures)


def test_a_verification_that_accepts_any_tag_proves_nothing() -> None:
    gh = FakeGh()
    gh.accept_any_tag = True

    failures, _ = _check(gh)

    assert len(failures) == 4
    assert all("was not refused for another tag: it verified" in failure for failure in failures)


def test_a_refusal_for_another_reason_is_not_the_refusal_looked_for() -> None:
    gh = FakeGh()
    gh.other_tag_answer = "connection reset"

    failures, _ = _check(gh)

    assert len(failures) == 4
    assert all(failure.endswith("another tag: connection reset") for failure in failures)


def test_an_image_built_from_another_commit_fails() -> None:
    failures, _ = _check(FakeGh(commit="b" * 40))

    assert failures == [
        f"{kind} provenance: built from {'b' * 40}, the tag is at {COMMIT}"
        for kind in ("slim", "full")
    ]


def test_attestations_signed_at_another_commit_than_the_tags_fail() -> None:
    gh = FakeGh()
    gh.signed_at = "c" * 40  # the tag was moved after the release

    failures, _ = _check(gh)

    assert [failure.split(":")[0] for failure in failures] == [
        "slim provenance",
        "slim SBOM",
        "full provenance",
        "full SBOM",
    ]
    assert all("expected SourceRepositoryDigest" in failure for failure in failures)


def test_a_statement_about_another_image_fails() -> None:
    gh = FakeGh()
    gh.subject[SLIM] = OTHER

    failures, _ = _check(gh)

    assert failures == [
        f"slim provenance: the provenance is about ['{OTHER}'], not {SLIM}",
        f"slim SBOM: the SBOM is about ['{OTHER}'], not {SLIM}",
    ]


def test_no_answer_is_a_failure_not_a_pass() -> None:
    gh = FakeGh()
    gh.down = True

    failures, said = _check(gh)

    assert [failure.split(":")[0] for failure in failures] == [
        "tag v1.2.3",
        "slim provenance",
        "slim SBOM",
        "full provenance",
        "full SBOM",
    ]
    assert all("the commit of the tag is not known" in failure for failure in failures[1:])
    assert not any("advisories" in line for line in said)
    assert not any(command[1] == "attestation" for command in gh.commands)


def test_an_osv_failure_is_a_failure_not_a_pass() -> None:
    def fetch(url: str, body: Any) -> Any:
        raise CheckError("no answer from https://api.osv.dev/v1/querybatch: timed out")

    failures, _ = _check(FakeGh(), osv=fetch)

    assert [failure.split(":")[0] for failure in failures] == ["slim advisories", "full advisories"]


def test_an_sbom_with_an_unknown_package_kind_fails() -> None:
    gh = FakeGh()
    gh.sboms[FULL] = _sbom("pkg:npm/left-pad@1.0.0")

    failures, _ = _check(gh)

    assert len(failures) == 1 and failures[0].startswith("full advisories: 1 package(s) cannot")


def test_advisories_are_still_listed_when_an_entry_cannot_be_asked_about() -> None:
    gh = FakeGh()
    gh.sboms[SLIM]["packages"].append({"name": "Simple Launcher", "versionInfo": "1.1.0.14"})
    osv = FakeOsv([_advisory("OLD", 46)], {REQUESTS: ["OLD"]})

    failures, _ = _check(gh, osv=osv)

    assert len(failures) == 1
    assert "1 package(s) cannot be named to OSV: ['Simple Launcher 1.1.0.14" in failures[0]
    assert "OLD (46 days) PyPI requests 2.0.0, fixed in 2.0.1" in failures[0]


def test_an_sbom_without_packages_fails() -> None:
    gh = FakeGh()
    gh.sboms[FULL] = {"packages": []}

    failures, _ = _check(gh)

    assert failures == ["full advisories: the SBOM names no package"]


@pytest.mark.parametrize("version", ["v0.4.3", "0.4", "latest", "0.4.3-full"])
def test_only_a_plain_version_is_accepted(version: str) -> None:
    with pytest.raises(SystemExit) as stopped:
        check_release.main([version])

    assert stopped.value.code == 2


@pytest.mark.parametrize(("failures", "code"), [([], 0), (["slim provenance: no"], 1)])
def test_the_exit_code_tells_whether_a_check_failed(
    monkeypatch: pytest.MonkeyPatch, failures: list[str], code: int
) -> None:
    monkeypatch.setattr(check_release, "check", lambda *args, **kwargs: failures)

    assert check_release.main(["1.2.3"]) == code
