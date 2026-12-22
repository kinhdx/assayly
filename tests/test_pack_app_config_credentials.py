from __future__ import annotations

import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from assayly.checks import declared_rules
from assayly.config import RunConfig
from assayly.models import FindingStatus, Report
from assayly.packs.app.config_credentials import ConfigCredentialsCheck, credential_name, kind_of
from assayly.reporters import JsonReporter, SarifReporter
from assayly.reporting import HtmlReporter, MarkdownReporter
from conftest import FakeRunner, run_checks

REVIEW = FindingStatus.NEEDS_REVIEW
SECRET_VALUE = "Plainly-Visible-9"  # noqa: S105 - an invented value that must never be reported
DEFAULT_VALUE = "Default-Visible-7"  # the same, written as a default

COMPOSE = f"""\
x-db-env: &db-env
  POSTGRES_PASSWORD: {SECRET_VALUE}
services:
  db:
    image: postgres
    environment:
      <<: *db-env
      POSTGRES_USER: app
      POSTGRES_PASSWORD_FILE: /run/secrets/db
  api:
    build:
      context: .
      args:
        - NPM_TOKEN={SECRET_VALUE}
        - NODE_ENV=production
    environment:
      - API_KEY={SECRET_VALUE}
      - SECRET_KEY=${{SECRET_KEY}}
      - JWT_SECRET
      - DB_PASSWORD=${{DB_PASSWORD:-{DEFAULT_VALUE}}}
      - ADMIN_PASSWORD=${{ADMIN_PASSWORD:?set it}}
      - SESSION_TOKEN=changeme
      - WEBHOOK_SECRET=
    env_file:
      - path: ./config/api.env
        required: false
  worker:
    image: worker
    env_file: worker.env
"""

API_ENV = f"""\
# api settings
export STRIPE_SECRET_KEY="{SECRET_VALUE}"
REDIS_URL=redis://cache:6379
LOG_LEVEL=info
"""

PROFILES = f"""\
warehouse:
  target: dev
  outputs:
    dev:
      type: postgres
      host: localhost
      user: analyst
      password: {SECRET_VALUE}
      dbname: analytics
    ci:
      type: postgres
      password: "{{{{ env_var('DBT_PASSWORD') }}}}"
      token: "{{{{ env_var('DBT_TOKEN', '{DEFAULT_VALUE}') }}}}"
      keyfile: /secrets/key.json
    bq:
      type: bigquery
      method: service-account-json
      keyfile_json:
        type: service_account
        private_key: {SECRET_VALUE}
      client_secret: {SECRET_VALUE}
    bq_ci:
      type: bigquery
      keyfile_json:
        private_key: "{{{{ env_var('BQ_KEY') }}}}"
    bq_example:
      type: bigquery
      keyfile_json:
        private_key: <your private key>
    dollar:
      type: postgres
      password: 'ab$Cdefgh9'
"""


def _write(target: Path, rel: str, text: str) -> None:
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(config: RunConfig, clock: Iterator[datetime]) -> Report:
    return run_checks(config, clock, FakeRunner(), ConfigCredentialsCheck())


def _found(report: Report) -> list[tuple[str, int | None]]:
    assert {f.status for f in report.findings} <= {REVIEW}
    assert all(not f.evidence for f in report.findings)
    return sorted((f.locations[0].path, f.locations[0].start_line or 0) for f in report.findings)


def _never_shown(report: Report) -> None:
    """No invented value reaches any report format."""
    outputs = [
        JsonReporter().render(report),
        SarifReporter().render(report),
        MarkdownReporter().render(report),
        HtmlReporter().render(report),
    ]
    for output in outputs:
        text = output.decode("utf-8") if isinstance(output, bytes) else output
        assert SECRET_VALUE not in text and DEFAULT_VALUE not in text


def test_compose_files(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "compose.yaml", COMPOSE)
    _write(config.target, "config/api.env", API_ENV)
    _write(config.target, "worker.env", "WORKER_TOKEN=${WORKER_TOKEN}\n")
    report = _run(config, clock)
    assert _found(report) == [
        ("compose.yaml", 2),  # through the merge key, at the anchor's line
        ("compose.yaml", 14),  # a build argument
        ("compose.yaml", 17),  # list form
        ("compose.yaml", 20),  # a literal default
        ("config/api.env", 2),  # an env file the service names
    ]
    messages = " ".join(f.message for f in report.findings)
    assert "service 'db'" in messages and "a build argument of service 'api'" in messages
    assert "default, used when the variable is not set" in messages
    assert report.run.checks[0].inputs == 3
    _never_shown(report)


def test_env_files(config: RunConfig, clock: Iterator[datetime]) -> None:
    text = (
        f"DB_PASSWORD={SECRET_VALUE}\n"  # 1
        f"API_TOKEN='{SECRET_VALUE}' # a comment\n"  # 2
        "SECRET_KEY=${SECRET_KEY}\n"
        "GITHUB_TOKEN=\n"
        "DEPLOY_TOKEN= # required in production\n"
        "AWS_SECRET_ACCESS_KEY=<your secret here>\n"
        "PASSWORD_LENGTH=32\n"
        "PASS_THROUGH_HEADERS=x-request-id,x-trace-id\n"
        "TOKEN_URL=https://auth.example.com/token\n"
        f"# OLD_PASSWORD={SECRET_VALUE}\n"
        "SIGNING_KEY_PATH=./keys/signing.pem\n"
    )
    _write(config.target, ".env", text)
    _write(config.target, "deploy/.env.example", "ADMIN_PASSWORD=change-me\nAPI_KEY=xxxxxxxx\n")
    _write(config.target, "deploy/prod.env", f"export DB_PASS={SECRET_VALUE}\n")
    report = _run(config, clock)
    assert _found(report) == [(".env", 1), (".env", 2), ("deploy/prod.env", 1)]
    assert report.run.checks[0].inputs == 3
    _never_shown(report)


def test_dbt_profiles(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "profiles.yml", PROFILES)
    report = _run(config, clock)
    assert _found(report) == [("profiles.yml", 8), ("profiles.yml", 13), ("profiles.yml", 18),
                              ("profiles.yml", 21), ("profiles.yml", 32)]  # fmt: skip
    names = sorted(f.message.split(" sets ")[1].split(",")[0] for f in report.findings)
    assert names == ["client_secret", "keyfile_json", "password", "password", "token"]
    assert "dbt profile 'warehouse', target 'dev'" in report.findings[0].message
    _never_shown(report)


def test_references_and_placeholders_give_nothing(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "docker-compose.override.yml",
        "services:\n  app:\n    environment:\n"
        "      DB_PASSWORD: ${DB_PASSWORD}\n      API_KEY: $API_KEY\n"
        "      SECRET_KEY: ${SECRET_KEY:-}\n      TOKEN: ${TOKEN:-$OTHER}\n"
        "      AUTH_ENABLED: 'true'\n      PASSWORD_MIN_LENGTH: 12\n",
    )
    _write(
        config.target,
        "profiles.yml",
        "p:\n  outputs:\n    dev:\n"
        "      password: \"{{ env_var('PW') }}\"\n      token: {{ env_var('T') }}\n",
    )
    _write(config.target, "settings.yml", f"password: {SECRET_VALUE}\n")  # not a file read here
    report = _run(config, clock)
    assert _found(report) == []
    assert report.run.checks[0].inputs == 2


def test_vendored_files_and_env_files_outside_the_target(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "vendor/lib/.env", f"API_TOKEN={SECRET_VALUE}\n")
    _write(config.target, "third_party/x/app.env", f"API_TOKEN={SECRET_VALUE}\n")
    _write(config.target.parent, "outside.env", f"API_TOKEN={SECRET_VALUE}\n")
    _write(
        config.target,
        "compose.yml",
        "services:\n  a:\n    env_file: [../outside.env, third_party/x/app.env]\n",
    )
    report = _run(config, clock)
    assert _found(report) == []
    assert report.run.checks[0].inputs == 1


def test_no_configuration_files(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(config.target, "app.py", "print('hi')\n")
    report = _run(config, clock)
    assert report.findings == []
    assert report.run.checks[0].inputs == 0


def test_unreadable_files(config: RunConfig, clock: Iterator[datetime]) -> None:
    bomb = "a: &a [x, x, x, x, x, x, x, x]\n" + "".join(
        f"{n}: &{n} [*{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}]\n"
        for p, n in zip("abcdefg", "bcdefgh", strict=True)
    )
    _write(config.target, "a/compose.yml", "services: [unclosed\n")
    _write(config.target, "b/compose.yml", "- a list\n")
    _write(config.target, "c/profiles.yml", bomb)
    (config.target / "d").mkdir()
    (config.target / "d/.env").write_bytes(b"API_TOKEN=\xff\xfe\n")
    report = _run(config, clock)
    assert sorted(f.locations[0].path for f in report.findings) == [
        "a/compose.yml",
        "b/compose.yml",
        "c/profiles.yml",
        "d/.env",
    ]
    assert {f.rule_id for f in report.findings} == {"config-file-unreadable"}


def test_credential_names() -> None:
    named = [
        "DB_PASSWORD", "dbPassword", "DB_PASS", "MYSQL_ROOT_PWD", "_AIRFLOW_WWW_USER_PASSWORD",
        "REDIS_HOST_PASSWORD", "GITHUB_TOKEN", "REFRESH_TOKEN", "client_secret", "API_KEY",
        "apiKey", "AWS_SECRET_ACCESS_KEY", "SECRET_KEY", "JWT_SIGNING_KEY", "MASTER_KEY",
        "private_key_passphrase", "spring.datasource.password",
    ]  # fmt: skip
    about = [
        "PASSWORD_FILE", "DB_PASSWORD_PATH", "TOKEN_URL", "SECRET_NAME", "PASSWORD_LENGTH",
        "TOKEN_EXPIRY", "API_KEY_HEADER", "PASS_THROUGH_HEADERS", "BYPASS_CACHE",
        "AIRFLOW__API__AUTH_BACKENDS", "GF_AUTH_ANONYMOUS_ORG_ROLE", "COOKIE_SAMESITE",
        "PAT_ENABLED", "CACHE_KEY", "LOG_LEVEL", "the password=x", "",
    ]  # fmt: skip
    assert [n for n in named if not credential_name(n)] == []
    assert [n for n in about if credential_name(n)] == []


def test_env_values_read_as_written(config: RunConfig, clock: Iterator[datetime]) -> None:
    text = (
        'API_TOKEN="" # fill in\n'
        "DB_PASSWORD='<db password>' # from the vault\n"
        f"ADMIN_PASSWORD='{SECRET_VALUE}$HOME'\n"  # 3: single quotes keep `$` literal
        "SMTP_PASSWORD=pa$$word-from-ops\n"  # 4: `$$` is a literal `$`
        "SESSION_SECRET=ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\n"
        f'PRIVATE_KEY="{SECRET_VALUE}\n'  # 6: a value that goes on past the line
        'more lines\n"\n'
        "SIGNING_KEY='\n"  # 9: the value starts on the next line
        f"{SECRET_VALUE}\n"
        "'\n"
        'DB_PASS="ab\\"cdefgh"\n'  # 12: an escaped quote
        "BROKEN_TOKEN='never closed\n"  # 13: read on its own line
        "OTHER_SECRET=fine\n"
        f"HASH_TOKEN=#{SECRET_VALUE}\n"  # 15: `#` with no space before it is part of the value
    )
    _write(config.target, ".env", text)
    _write(
        config.target,
        "compose.yml",
        "services:\n  a:\n    environment:\n"
        f"      - not a name={SECRET_VALUE}\n      - '{SECRET_VALUE}=TOKEN'\n",
    )
    report = _run(config, clock)
    assert _found(report) == [
        (".env", 3), (".env", 4), (".env", 6), (".env", 9), (".env", 12), (".env", 13), (".env", 15)
    ]  # fmt: skip
    _never_shown(report)


def test_percent_signs_are_literal(config: RunConfig, clock: Iterator[datetime]) -> None:
    # Compose, env files and dbt have no `%NAME%` reference; `{% ... %}` is still Jinja.
    _write(config.target, ".env", f"DB_PASSWORD={SECRET_VALUE}%PASS%word\n")
    _write(
        config.target,
        "profiles.yml",
        "p:\n  outputs:\n    dev:\n"
        f"      password: {SECRET_VALUE}%A%\n"  # 4
        "      token: \"{% if prod %}{{ env_var('T') }}{% endif %}\"\n",
    )
    report = _run(config, clock)
    assert _found(report) == [(".env", 1), ("profiles.yml", 4)]
    _never_shown(report)


def test_env_files_in_the_raw_format(config: RunConfig, clock: Iterator[datetime]) -> None:
    # `format: raw` turns off interpolation: `$` is part of the value. A file named both ways is
    # read both ways and a setting found in both is reported once.
    _write(
        config.target,
        "compose.yaml",
        "services:\n"
        "  a:\n    env_file:\n      - path: raw.env\n        format: raw\n      - both.env\n"
        "  b:\n    env_file:\n      - path: both.env\n        format: raw\n",
    )
    _write(
        config.target,
        "raw.env",
        f"DB_PASSWORD={SECRET_VALUE}$HOME\n"  # 1
        "API_TOKEN=${API_TOKEN}\n"
        f"SESSION_SECRET={SECRET_VALUE}${{x}}\n",  # 3: `${x}` inside a value is written out too
    )
    _write(
        config.target,
        "both.env",
        f"SECRET_KEY={SECRET_VALUE}\n"  # 1: in both formats, reported once
        f"API_TOKEN={SECRET_VALUE}$x\n",  # 2: only as raw
    )
    _write(config.target, "plain.env", f"DB_PASSWORD={SECRET_VALUE}$HOME\n")  # a reference
    report = _run(config, clock)
    assert _found(report) == [("both.env", 1), ("both.env", 2), ("raw.env", 1), ("raw.env", 3)]
    assert report.run.checks[0].inputs == 4
    _never_shown(report)


def test_unclosed_quotes_are_read_in_linear_time(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    text = "A_TOKEN='x\n" + "LOG_LEVEL=info\n" * 20_000 + 'B_TOKEN="' + "y" * 200_000 + "\n"
    _write(config.target, ".env", text)
    started = time.perf_counter()
    report = _run(config, clock)
    assert time.perf_counter() - started < 5
    # B_TOKEN, read on its own line; A_TOKEN's value, read on its own line, is too short.
    assert _found(report) == [(".env", 20_002)]
    assert "B_TOKEN" in report.findings[0].message


def test_file_kinds() -> None:
    assert kind_of("compose.yaml") == "compose"
    assert kind_of("infra/compose.lakehouse.yml") == "compose"
    assert kind_of("docker-compose.prod.YML") == "compose"
    assert kind_of("dbt/profiles.yml") == "profiles"
    assert kind_of(".env") == kind_of(".env.local") == kind_of("prod.env") == "env"
    assert kind_of("composer.json") is None
    assert kind_of("environment.yml") is None


def test_rule_ids_are_mapped() -> None:
    rules, covers = declared_rules("assayly.packs.app", ConfigCredentialsCheck.id)
    assert {r.match for r in rules} == {"config-file-unreadable", "config-literal-credential"}
    assert covers
