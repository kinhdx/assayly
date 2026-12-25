from __future__ import annotations

import itertools
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from assayly.checks import declared_rules
from assayly.config import RunConfig
from assayly.models import CheckOutcome, Finding, FindingStatus, Report
from assayly.packs.app.gitlab_ci import GitlabCiCheck
from conftest import FakeRunner, run_checks

CONFIRMED, REVIEW = FindingStatus.CONFIRMED, FindingStatus.NEEDS_REVIEW
CI = ".gitlab-ci.yml"
SHA = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "sha256:" + "ab" * 32
SECRET_VALUE = "Plainly-Visible-9"  # noqa: S105 - an invented value that must never reach a message

# A hardened pipeline: includes pinned, images by digest, no credentials, a default timeout.
CLEAN = f"""\
spec:
  inputs:
    stage:
      default: test
---
include:
  - local: /ci/shared.yml
  - template: Jobs/Secret-Detection.gitlab-ci.yml
  - project: platform/ci-templates
    ref: {SHA}
    file: /build.yml
  - component: $CI_SERVER_FQDN/platform/components/lint@1.4.2
  - component: gitlab.example.com/platform/components/scan@{SHA}
  - remote: https://ci.example.com/shared.yml
    integrity: sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
variables:
  BUILD_IMAGE: registry.example.com/build@{DIGEST}
  REGISTRY_TOKEN: $CI_JOB_TOKEN
  SECRET_DETECTION_DISABLED: "true"
  API_TOKEN_URL: https://auth.example.com/token
  DB_PASSWORD: ""
default:
  image: python@{DIGEST}
  timeout: 20 minutes
build:
  extends: .base
  image: $BUILD_IMAGE
  services:
    - postgres@{DIGEST}
    - name: redis@{DIGEST}
      alias: cache
  script: [make build]
deploy:
  trigger:
    project: platform/deploy
"""

SHARED = """\
.base:
  timeout: 10m
"""


def _write(target: Path, rel: str, text: str) -> None:
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(config: RunConfig, clock: Iterator[datetime]) -> Report:
    return run_checks(config, clock, FakeRunner(), GitlabCiCheck())


def _found(report: Report) -> list[tuple[str, str, int | None, FindingStatus]]:
    return sorted(
        (f.rule_id, f.locations[0].path, f.locations[0].start_line, f.status)
        for f in report.findings
    )


def _rules(text: str, config: RunConfig, clock: Iterator[datetime]) -> list[str]:
    _write(config.target, CI, text)
    return sorted(f.rule_id for f in _run(config, clock).findings)


def _other_than_timeouts(report: Report) -> list[Finding]:
    return [f for f in report.findings if f.rule_id != "gitlab-job-no-timeout"]


def test_a_hardened_pipeline_gives_nothing(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "ci/shared.yml", SHARED)
    _write(config.target, CI, CLEAN)
    report = _run(config, clock)
    assert report.findings == []
    assert report.run.checks[0].inputs == 2  # the pipeline and the file it includes


def test_no_pipeline_means_nothing_to_check(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "ci.yml", "stages: [test]\n")
    report = _run(config, clock)
    assert report.findings == []
    assert report.run.checks[0].inputs == 0


# --- includes -----------------------------------------------------------------------------------

INCLUDES = f"""\
include:
  - project: platform/ci-templates
    file: /build.yml
  - project: platform/ci-templates
    ref: main
    file: [/a.yml, /b.yml]
  - project: platform/ci-templates
    ref: {SHA}
    file: /c.yml
  - component: gitlab.example.com/platform/components/lint@~latest
  - component: gitlab.example.com/platform/components/lint@1
  - component: gitlab.example.com/platform/components/lint@1.2
  - component: gitlab.example.com/platform/components/lint@main
  - component: gitlab.example.com/platform/components/lint
  - component: gitlab.example.com/platform/components/lint@1.2.3
  - remote: https://ci.example.com/unverified.yml
  - https://ci.example.com/bare.yml
  - template: Auto-DevOps.gitlab-ci.yml
default:
  timeout: 5m
"""


def test_includes_by_moving_references(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, CI, INCLUDES)
    found = _found(_run(config, clock))
    assert found == [
        ("gitlab-include-remote-unverified", CI, 16, CONFIRMED),
        ("gitlab-include-remote-unverified", CI, 17, CONFIRMED),
        ("gitlab-include-unpinned", CI, 2, CONFIRMED),  # no ref: HEAD
        ("gitlab-include-unpinned", CI, 4, REVIEW),  # a branch or tag
        ("gitlab-include-unpinned", CI, 10, CONFIRMED),  # ~latest
        ("gitlab-include-unpinned", CI, 11, CONFIRMED),  # 1
        ("gitlab-include-unpinned", CI, 12, CONFIRMED),  # 1.2
        ("gitlab-include-unpinned", CI, 13, REVIEW),  # main
        ("gitlab-include-unpinned", CI, 14, CONFIRMED),  # no version
    ]


def test_include_messages_name_the_reference(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, CI, INCLUDES)
    by_line = {f.locations[0].start_line: f for f in _run(config, clock).findings}
    assert "without a ref" in by_line[2].message
    assert "'main'" in by_line[4].message
    assert "'~latest'" in by_line[10].message
    assert (
        by_line[10].evidence
        and "docs.gitlab.com/ci/components" in by_line[10].evidence[0].description
    )
    assert by_line[16].evidence and "integrity" in by_line[16].remediation


def test_a_single_include_mapping_is_read(config: RunConfig, clock: Iterator[datetime]) -> None:
    text = "include:\n  remote: https://ci.example.com/x.yml\ndefault:\n  timeout: 5m\n"
    assert _rules(text, config, clock) == ["gitlab-include-remote-unverified"]


# --- local includes ------------------------------------------------------------------------------


def test_an_include_that_cannot_be_a_file_name_is_not_an_error(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    long_name = "a" * 300 + ".yml"  # longer than a file system allows: the lookup raises
    _write(config.target, CI, f"include:\n  - local: {long_name}\nbuild:\n  script: [make]\n")

    report = _run(config, clock)

    assert report.run.checks[0].outcome is not CheckOutcome.ERROR


def test_local_includes_are_read_with_the_pipeline(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        CI,
        "include:\n  - local: .gitlab/ci/*.yml\n  - /ci/extra.yml\n  - local: ../outside.yml\n"
        "build:\n  extends: .base\n  script: [make]\n",
    )
    _write(config.target, ".gitlab/ci/base.yml", ".base:\n  timeout: 10m\n")
    _write(
        config.target,
        ".gitlab/ci/test.yml",
        f"test:\n  image: node:22\n  variables:\n    NPM_TOKEN: {SECRET_VALUE}\n  script: [t]\n",
    )
    _write(config.target, "ci/extra.yml", "include:\n  - local: /ci/nested.yml\n")
    _write(config.target, "ci/nested.yml", "lint:\n  script: [lint]\n")
    report = _run(config, clock)
    assert _found(report) == [
        ("gitlab-image-not-pinned", ".gitlab/ci/test.yml", 2, REVIEW),
        ("gitlab-job-no-timeout", ".gitlab/ci/test.yml", 1, REVIEW),
        ("gitlab-job-no-timeout", "ci/nested.yml", 1, REVIEW),
        ("gitlab-variable-credential", ".gitlab/ci/test.yml", 4, REVIEW),
    ]
    assert report.run.checks[0].inputs == 5
    assert all(SECRET_VALUE not in f.message for f in report.findings)


def test_a_sub_project_pipeline_counts_and_vendored_ones_do_not(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "services/api/.gitlab-ci.yml", "test:\n  script: [t]\n")
    _write(config.target, "vendor/lib/.gitlab-ci.yml", "test:\n  script: [t]\n")
    assert _found(_run(config, clock)) == [
        ("gitlab-job-no-timeout", "services/api/.gitlab-ci.yml", 1, REVIEW)
    ]


# --- images -------------------------------------------------------------------------------------

IMAGES = f"""\
variables:
  APP_IMAGE: registry.example.com/app:1.0
default:
  image: python:3.12
  timeout: 5m
lint:
  image:
    name: linter:latest
    entrypoint: [""]
  script: [lint]
test:
  image: $APP_IMAGE
  services:
    - postgres
    - name: $CI_REGISTRY_IMAGE/db:dev
      alias: db
    - name: cache@{DIGEST}
  script: [test]
again:
  image: python:3.12
  script: [again]
child:
  trigger:
    include: child.yml
"""


def test_images_not_pinned_by_digest(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, CI, IMAGES)
    findings = _other_than_timeouts(_run(config, clock))
    assert [(f.rule_id, f.locations[0].start_line, f.status) for f in findings] == [
        ("gitlab-image-not-pinned", 4, REVIEW)
    ]
    message = findings[0].message
    for name in (
        "python:3.12",
        "linter:latest",
        "registry.example.com/app:1.0",
        "postgres",
        "$CI_REGISTRY_IMAGE/db:dev (set by a variable not in the file)",
    ):
        assert name in message
    assert "cache@" not in message
    assert message.count("python:3.12") == 1
    assert "2 of them use `latest` or no tag" in message


def test_the_including_file_wins_a_variable(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        CI,
        "include:\n  - local: /ci/first.yml\n  - local: /ci/second.yml\n"
        "variables:\n  MAIN_IMG: node:latest\n"
        "a:\n  image: $MAIN_IMG\n  timeout: 5m\n  script: [a]\n"
        "b:\n  image: $LATER_IMG\n  timeout: 5m\n  script: [b]\n",
    )
    _write(
        config.target,
        "ci/first.yml",
        f"include:\n  - local: /ci/nested.yml\nvariables:\n  MAIN_IMG: node@{DIGEST}\n"
        "  LATER_IMG: tool:1\n",
    )
    _write(config.target, "ci/nested.yml", f"variables:\n  LATER_IMG: tool@{DIGEST}\n")
    _write(config.target, "ci/second.yml", f"variables:\n  LATER_IMG: tool@{DIGEST}\n")
    (finding,) = _run(config, clock).findings
    assert finding.rule_id == "gitlab-image-not-pinned"
    assert "node:latest" in finding.message  # the pipeline file's own value wins
    assert "tool" not in finding.message  # the later include wins over the earlier one


def test_a_default_image_is_resolved_with_each_jobs_variables(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        f"variables:\n  IMG: node@{DIGEST}\ndefault:\n  image: $IMG\n"
        "pinned:\n  timeout: 5m\n  script: [a]\n"
        "overridden:\n  variables:\n    IMG: node:latest\n  timeout: 5m\n  script: [b]\n"
        f"own:\n  variables:\n    IMG: tool:2\n  image: tool@{DIGEST}\n  timeout: 5m\n"
        "  script: [c]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert finding.rule_id == "gitlab-image-not-pinned"
    assert "node:latest" in finding.message
    assert "tool:2" not in finding.message  # that job runs its own image, not the default


def test_a_job_that_does_not_inherit_the_default_image(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        f"variables:\n  IMG: node@{DIGEST}\ndefault:\n  image: $IMG\n"
        "off:\n  inherit:\n    default: false\n  variables:\n    IMG: node:7\n"
        "  timeout: 5m\n  script: [a]\n"
        "listed:\n  inherit:\n    default: [services]\n  variables:\n    IMG: node:8\n"
        "  timeout: 5m\n  script: [b]\n"
        "on:\n  variables:\n    IMG: node:9\n  timeout: 5m\n  script: [c]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert "node:9" in finding.message
    assert "node:7" not in finding.message and "node:8" not in finding.message


def test_a_job_variable_resolves_an_image(config: RunConfig, clock: Iterator[datetime]) -> None:
    text = (
        f"default:\n  timeout: 5m\nbuild:\n  variables:\n    IMG: tool@{DIGEST}\n"
        "  image: ${IMG}\n  timeout: 5m\n  script: [b]\n"
    )
    assert _rules(text, config, clock) == []


def test_a_template_image_is_resolved_with_each_extending_jobs_variables(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        f"variables:\n  IMG: node@{DIGEST}\n"
        ".base:\n  image: $IMG\n  timeout: 5m\n"
        "pinned:\n  extends: .base\n  script: [a]\n"
        "overridden:\n  extends: .base\n  variables:\n    IMG: node:latest\n  script: [b]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert finding.rule_id == "gitlab-image-not-pinned"
    assert finding.locations[0].start_line == 4  # where the template writes the image
    assert "node:latest" in finding.message


def test_a_template_whose_jobs_all_pin_its_image_gives_nothing(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # Read on its own, `$IMG` is a variable not in the file; every job that runs it sets it.
    text = (
        ".base:\n  image: $IMG\n  timeout: 5m\n"
        f"a:\n  extends: .base\n  variables:\n    IMG: node@{DIGEST}\n  script: [a]\n"
        ".unused:\n  image: tool:1\n"  # a template no job extends is read as written
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert "tool:1" in finding.message and "$IMG" not in finding.message


def test_job_variables_in_another_file_resolve_its_image(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        CI,
        f"include:\n  - local: /ci/build.yml\nvariables:\n  IMG: node@{DIGEST}\n"
        "build:\n  variables:\n    IMG: node:latest\n",
    )
    _write(config.target, "ci/build.yml", "build:\n  image: $IMG\n  timeout: 5m\n  script: [b]\n")
    (finding,) = _run(config, clock).findings
    assert finding.locations[0].path == "ci/build.yml"
    assert "node:latest" in finding.message


def test_a_job_that_does_not_inherit_the_pipeline_variables(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        f"variables:\n  IMG: node@{DIGEST}\n  OTHER: x\n"
        "off:\n  inherit:\n    variables: false\n  image: $IMG\n  timeout: 5m\n  script: [a]\n"
        "listed:\n  inherit:\n    variables: [IMG]\n  image: $IMG\n  timeout: 5m\n"
        "  script: [b]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert finding.locations[0].start_line == 7  # only the job that drops the variables
    assert "$IMG (set by a variable not in the file)" in finding.message


def test_an_image_mapping_is_merged_key_by_key(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # A job that sets only `entrypoint` still runs the image its template or another file names.
    _write(
        config.target,
        CI,
        "include:\n  - local: /ci/a.yml\n"
        ".base:\n  image:\n    name: node:18\n"
        "build:\n  extends: .base\n  image:\n    entrypoint: ['']\n  timeout: 5m\n  script: [a]\n"
        "test:\n  image:\n    entrypoint: ['']\n",
    )
    _write(
        config.target,
        "ci/a.yml",
        "test:\n  image:\n    name: tool:2\n  timeout: 5m\n  script: [t]\n",
    )
    findings = {f.locations[0].path: f for f in _run(config, clock).findings}
    assert "node:18" in findings[CI].message and findings[CI].locations[0].start_line == 5
    assert "tool:2" in findings["ci/a.yml"].message


def test_inherit_settings_are_merged_key_by_key(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        f"variables:\n  IMG: node@{DIGEST}\n"
        ".t:\n  inherit:\n    variables: false\n"
        "build:\n  extends: .t\n  inherit:\n    default: false\n  image: $IMG\n"
        "  timeout: 5m\n  script: [a]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert "$IMG (set by a variable not in the file)" in finding.message


def test_images_only_trigger_jobs_use_are_not_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        "default:\n  timeout: 5m\n"
        ".t:\n  image: tool:1\n"
        "deploy:\n  extends: .t\n  trigger:\n    project: x/y\n"
    )
    assert _rules(text, config, clock) == []


def test_a_default_image_mapping_is_merged_across_files(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        CI,
        "include:\n  - local: /ci/a.yml\ndefault:\n  image:\n    entrypoint: ['']\n"
        "build:\n  timeout: 5m\n  script: [b]\n",
    )
    _write(config.target, "ci/a.yml", "default:\n  image:\n    name: node:latest\n")
    (finding,) = _run(config, clock).findings
    assert finding.locations[0].path == "ci/a.yml" and "node:latest" in finding.message


def test_null_variables_drop_the_inherited_ones(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        f".t:\n  variables:\n    IMG: node@{DIGEST}\n"
        "build:\n  extends: .t\n  variables: null\n  image: $IMG\n  timeout: 5m\n  script: [b]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert "$IMG (set by a variable not in the file)" in finding.message


def test_a_later_parents_null_variables_drop_an_earlier_parents(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        f".pinned:\n  variables:\n    IMG: node@{DIGEST}\n.cleared:\n  variables: null\n"
        "build:\n  extends: [.pinned, .cleared]\n  image: $IMG\n  timeout: 5m\n  script: [b]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert "$IMG (set by a variable not in the file)" in finding.message


def test_a_later_mapping_after_null_variables_keeps_the_earlier_parents(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # `.restored` drops its template's variables and sets its own: a mapping, not null.
    text = (
        f"variables:\n  IMG: node@{DIGEST}\n"
        ".first:\n  variables:\n    IMG: node:latest\n"
        ".cleared:\n  variables: null\n"
        ".restored:\n  extends: .cleared\n  variables:\n    OTHER: x\n"
        "build:\n  extends: [.first, .restored]\n  image: $IMG\n  timeout: 5m\n  script: [b]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert "node:latest" in finding.message


def test_a_variable_that_is_not_a_literal_hides_the_inherited_one(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        f".t:\n  variables:\n    IMG: node@{DIGEST}\n.vars:\n  variables:\n    IMG: node:latest\n"
        "build:\n  extends: .t\n  variables:\n    IMG: !reference [.vars, variables, IMG]\n"
        "  image: $IMG\n  timeout: 5m\n  script: [b]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert "${IMG} (set by a variable not in the file)" in finding.message


def test_a_shared_file_runs_the_images_of_each_pipeline(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    shared = "build:\n  image: $IMG\n  timeout: 5m\n  script: [b]\n"
    _write(config.target, "sub/ci/shared.yml", shared)
    _write(
        config.target,
        CI,
        f"include:\n  - local: /sub/ci/shared.yml\nvariables:\n  IMG: node@{DIGEST}\n",
    )
    _write(
        config.target,
        "sub/.gitlab-ci.yml",
        "include:\n  - local: /ci/shared.yml\nvariables:\n  IMG: node:latest\n",
    )
    (finding,) = _run(config, clock).findings
    assert finding.locations[0].path == "sub/ci/shared.yml" and "node:latest" in finding.message


def test_a_later_parents_null_trigger_wins(config: RunConfig, clock: Iterator[datetime]) -> None:
    text = (
        ".downstream:\n  trigger: group/project\n.local:\n  trigger: null\n"
        "job:\n  extends: [.downstream, .local]\n  script: [a]\n"
    )
    assert _rules(text, config, clock) == ["gitlab-job-no-timeout"]


def test_a_file_included_again_takes_its_last_place(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        CI,
        "include:\n  - local: /ci/a.yml\n  - local: /ci/b.yml\n  - local: /ci/a.yml\n"
        "build:\n  image: $IMG\n  timeout: 5m\n  script: [b]\n",
    )
    _write(config.target, "ci/a.yml", "variables:\n  IMG: node:latest\n")
    _write(config.target, "ci/b.yml", f"variables:\n  IMG: node@{DIGEST}\n")
    (finding,) = _run(config, clock).findings
    assert "node:latest" in finding.message  # a.yml, read again after b.yml, wins


def test_includes_that_loop_are_read_once(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, CI, "include:\n  - local: /ci/a.yml\n")
    _write(config.target, "ci/a.yml", "include:\n  - local: /ci/b.yml\n")
    _write(
        config.target, "ci/b.yml", "include:\n  - local: /ci/a.yml\n  - local: /.gitlab-ci.yml\n"
    )
    report = _run(config, clock)
    assert report.findings == []
    assert report.run.checks[0].inputs == 3


# --- credentials --------------------------------------------------------------------------------

CREDENTIALS = f"""\
variables:
  DEPLOY_TOKEN: {SECRET_VALUE}
  ADMIN_PASSWORD:
    value: {SECRET_VALUE}
    description: Admin login
  REGISTRY_TOKEN: $CI_JOB_TOKEN
  TOKEN_FILE: /run/token
  SECRET_DETECTION_EXCLUDED_PATHS: tests/
  FEATURE_SECRET: "false"
  LOG_LEVEL: debug
.vars: &vars
  CLIENT_SECRET: {SECRET_VALUE}
default:
  timeout: 5m
test:
  variables:
    <<: *vars
    API_KEY: {SECRET_VALUE}
  services:
    - name: postgres@{DIGEST}
      variables:
        POSTGRES_PASSWORD: {SECRET_VALUE}
  image: python@{DIGEST}
  script: [test]
other:
  variables: *vars
  image: python@{DIGEST}
  script: [other]
"""


def test_more_credential_names_and_values(config: RunConfig, clock: Iterator[datetime]) -> None:
    text = (
        "variables:\n"
        "  DB_PASS: pa$$word\n"
        "  SIGNING_KEY: abc123\n"
        "  POSTGRES_PASSWORD: 123456\n"
        "  TOKEN_TTL: 3600\n"
        "  CACHE_KEY: deps-v1\n"
        "  REFERENCE_TOKEN: $${OTHER}x\n"
        "  WRAPPED_TOKEN: ${OTHER}\n"
        "default:\n"
        "  services:\n"
        "    - name: postgres@" + DIGEST + "\n"
        "      variables:\n"
        "        SHARED_PASSWORD: hunter2\n"
    )
    _write(config.target, CI, text)
    (finding,) = _other_than_timeouts(_run(config, clock))
    message = finding.message
    for name in (
        "DB_PASS",
        "SIGNING_KEY",
        "POSTGRES_PASSWORD",
        "REFERENCE_TOKEN",
        "SHARED_PASSWORD",
    ):
        assert name in message
    for name in ("TOKEN_TTL", "CACHE_KEY", "WRAPPED_TOKEN"):
        assert name not in message
    for literal in ("pa$$word", "abc123", "123456", "hunter2", "deps-v1"):
        assert literal not in message


def test_a_value_that_does_not_expand_is_literal(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        "variables:\n"
        "  DB_PASSWORD:\n    value: literal$pAssword\n    expand: false\n"
        "  API_TOKEN:\n    value: $OTHER\n"
    )
    _write(config.target, CI, text)
    (finding,) = _other_than_timeouts(_run(config, clock))
    assert "DB_PASSWORD" in finding.message and "API_TOKEN" not in finding.message
    assert "pAssword" not in finding.message


def test_credentials_in_rule_variables(config: RunConfig, clock: Iterator[datetime]) -> None:
    text = (
        "workflow:\n  rules:\n    - when: always\n      variables:\n"
        f"        RELEASE_TOKEN: {SECRET_VALUE}\n"
        "deploy:\n  rules:\n    - if: $CI_COMMIT_TAG\n      variables:\n"
        f"        DEPLOY_PASSWORD: {SECRET_VALUE}\n  script: [deploy]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _other_than_timeouts(_run(config, clock))
    assert "RELEASE_TOKEN" in finding.message and "DEPLOY_PASSWORD" in finding.message
    assert SECRET_VALUE not in finding.message


def test_credentials_written_in_variables(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, CI, CREDENTIALS)
    findings = _other_than_timeouts(_run(config, clock))
    assert [(f.rule_id, f.locations[0].start_line, f.status) for f in findings] == [
        ("gitlab-variable-credential", 2, REVIEW)
    ]
    message = findings[0].message
    for name in ("DEPLOY_TOKEN", "ADMIN_PASSWORD", "CLIENT_SECRET", "API_KEY", "POSTGRES_PASSWORD"):
        assert name in message
    for name in ("REGISTRY_TOKEN", "TOKEN_FILE", "SECRET_DETECTION", "FEATURE_SECRET", "LOG_LEVEL"):
        assert name not in message
    assert message.count("CLIENT_SECRET") == 1
    assert SECRET_VALUE not in message
    assert not findings[0].evidence


# --- timeouts -----------------------------------------------------------------------------------

TIMEOUTS = """\
.timed: &timed
  timeout: 10m
.slow:
  timeout: 2h
own:
  timeout: 30 minutes
  script: [a]
extends-one:
  extends: .slow
  script: [b]
extends-list:
  extends: [.other, .slow]
  script: [c]
merged:
  <<: *timed
  script: [d]
from-elsewhere:
  extends: .defined-in-a-template
  script: [e]
empty:
  timeout:
  script: [f]
plain:
  script: [g]
.other:
  script: [h]
bridge:
  trigger: platform/downstream
"""


def test_jobs_without_a_timeout(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, CI, TIMEOUTS)
    findings = _run(config, clock).findings
    assert [(f.rule_id, f.locations[0].start_line, f.status) for f in findings] == [
        ("gitlab-job-no-timeout", 20, REVIEW)
    ]
    message = findings[0].message
    assert "empty, plain" in message
    assert "not read" not in message  # nothing is included from elsewhere


def test_a_default_timeout_is_named_not_relied_on(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, CI, "default:\n  timeout: 1h\nplain:\n  script: [g]\n")
    (finding,) = _run(config, clock).findings
    assert finding.rule_id == "gitlab-job-no-timeout"
    assert "ci_default_timeout_inheritance" in finding.message


def test_overlapping_extends_are_resolved_once(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    # 11 levels (GitLab's limit) of templates, each extending all eight above: 8^11 paths.
    levels = [[f".l{level}-{i}" for i in range(8)] for level in range(11)]
    lines = [f"{name}:\n  variables: {{A: b}}\n" for name in levels[0]]
    for upper, lower in itertools.pairwise(levels):
        parents = ", ".join(upper)
        lines += [f"{name}:\n  extends: [{parents}]\n" for name in lower]
    lines.append(f"job:\n  extends: [{', '.join(levels[-1])}]\n  script: [x]\n")
    _write(config.target, CI, "".join(lines))
    started = time.monotonic()
    (finding,) = _run(config, clock).findings
    assert time.monotonic() - started < 5
    assert "job(s) job set no" in finding.message


def test_the_including_file_overrides_an_included_jobs_extends(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    templates = ".timed:\n  timeout: 5m\n.untimed:\n  script: [x]\n"
    _write(config.target, "ci/jobs.yml", "build:\n  extends: .timed\ntest:\n  extends: .untimed\n")
    _write(
        config.target,
        CI,
        "include: /ci/jobs.yml\n"
        + templates
        + "build:\n  extends: .untimed\n  script: [b]\ntest:\n  extends: .timed\n  script: [t]\n",
    )
    (finding,) = _run(config, clock).findings
    assert finding.rule_id == "gitlab-job-no-timeout"
    assert "job(s) build set no" in finding.message
    assert finding.locations[0].path == CI


def test_an_extends_chain_longer_than_gitlab_allows_is_not_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    chain = "".join(f".t{n}:\n  extends: .t{n + 1}\n" for n in range(3000))
    _write(config.target, CI, chain + "job:\n  extends: .t0\n  script: [x]\n")
    assert _run(config, clock).findings == []


def test_an_explicit_null_timeout_drops_the_inherited_one(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = ".base:\n  timeout: 10m\njob:\n  extends: .base\n  timeout: null\n  script: [x]\n"
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert "job(s) job set no" in finding.message


def test_a_later_parent_decides_the_timeout(config: RunConfig, clock: Iterator[datetime]) -> None:
    text = (
        ".timed:\n  timeout: 10m\n.clear:\n  timeout: null\n.other:\n  script: [o]\n"
        "cleared:\n  extends: [.timed, .clear]\n  script: [a]\n"
        "kept:\n  extends: [.clear, .timed, .other]\n  script: [b]\n"
    )
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert "job(s) cleared set no" in finding.message


def test_a_job_that_extends_a_trigger_is_not_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = ".downstream:\n  trigger: group/project\nrelease:\n  extends: .downstream\n"
    assert _rules(text, config, clock) == []


def test_a_null_trigger_drops_the_inherited_one(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = (
        ".downstream:\n  trigger: group/project\n"
        "local:\n  extends: .downstream\n  trigger: null\n  image: node:1\n  script: [a]\n"
    )
    assert _rules(text, config, clock) == ["gitlab-image-not-pinned", "gitlab-job-no-timeout"]


def test_extends_that_loop_are_not_reported(config: RunConfig, clock: Iterator[datetime]) -> None:
    text = "a:\n  extends: b\n  script: [a]\nb:\n  extends: a\n  script: [b]\n"
    assert _rules(text, config, clock) == []


def test_remote_includes_are_named_in_the_timeout_message(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = "include:\n  - template: Jobs/Build.gitlab-ci.yml\nplain:\n  script: [g]\n"
    _write(config.target, CI, text)
    (finding,) = _run(config, clock).findings
    assert "were not read and may set it" in finding.message


# --- unreadable files ---------------------------------------------------------------------------


def test_unreadable_pipelines(config: RunConfig, clock: Iterator[datetime]) -> None:
    bomb = "a: &a [x, x, x, x, x, x, x, x]\n" + "".join(
        f"{n}: &{n} [*{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}]\n"
        for p, n in zip("abcdefg", "bcdefgh", strict=True)
    )
    cases = {
        "a/.gitlab-ci.yml": "build: [unclosed\n",
        "b/.gitlab-ci.yml": "a: 1\n---\nb: 2\n---\nc: 3\n",
        "c/.gitlab-ci.yml": "- a\n- b\n",
        "d/.gitlab-ci.yml": bomb,
        "e/.gitlab-ci.yml": "",
    }
    for rel, text in cases.items():
        _write(config.target, rel, text)
    (config.target / "f").mkdir()
    (config.target / "f" / ".gitlab-ci.yml").write_bytes(b"\xff\xfe\x00bad")
    found = _found(_run(config, clock))
    assert [(rule, path) for rule, path, _, _ in found] == [
        ("gitlab-ci-unreadable", f"{d}/.gitlab-ci.yml") for d in "abcdef"
    ]
    assert all(status is REVIEW for *_, status in found)


def test_rule_ids_are_all_mapped(config: RunConfig, clock: Iterator[datetime]) -> None:
    mapped = {r.match for r in declared_rules("assayly.packs.app", "app.gitlab-ci")[0]}
    assert mapped == {
        "gitlab-ci-unreadable",
        "gitlab-include-unpinned",
        "gitlab-include-remote-unverified",
        "gitlab-image-not-pinned",
        "gitlab-variable-credential",
        "gitlab-job-no-timeout",
    }
