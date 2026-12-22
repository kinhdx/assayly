# `app.config-credentials`: credentials written in configuration files

Reads, as YAML or text (nothing is run and no network is used, and files under `vendor/`,
`third_party/` or `node_modules/` are skipped):

- Docker Compose files (`compose.yaml`, `compose.<name>.yml`, `docker-compose.yml`,
  `docker-compose.<name>.yml`, `.yaml` or `.yml`; `compose.override.yml` included): each
  service's `environment` and `build.args`, as a mapping or a list of `NAME=value`, through YAML
  merge keys (`<<: *anchor`), and the env
  files a service names with `env_file` (a path, a list, or `path:` entries, from the Compose
  file's folder and inside the audited folder; with `format: raw` the rest of each line is the
  value, `$` included, and a file named both ways is read both ways);
- env files: `.env`, `.env.<name>` (example files included) and `<name>.env`, one `NAME=value`
  per line (`export`, quotes and ` #` comments read; a quoted value may go on over several
  lines, and `\"` escapes a quote inside double quotes);
- dbt `profiles.yml` or `profiles.yaml`: the settings of each target under `outputs`.

## Findings

| Rule | Status | Severity | When |
|---|---|---|---|
| `config-literal-credential` | review | medium | a setting whose name says it holds a credential (`password`, `pass` at the end, `pwd`, `secret`, `token`, `api_key`, `private_key`, `access_key`, `credential`, ...; in dbt profiles also `client_secret`, `refresh_token`, `private_key_passphrase`, and `keyfile_json` written inline) has a value written in the file, or refers to a variable with a default written in the file (`${NAME:-value}`, `${NAME-value}`, `env_var('NAME', 'value')`), which is used when the variable is not set; one finding per setting |
| `config-file-unreadable` | review | low | a Compose file or profile that is not YAML, more than one document, not a mapping, empty, nested too deeply, or whose aliases expand past twice its size; any file over 1 MB or not UTF-8 |

Not reported: a value that refers to a variable (`${NAME}`, `$NAME`, `${NAME:?message}`,
`{{ env_var('NAME') }}` or other Jinja), a default that refers to another variable, an empty value,
an obvious placeholder (`changeme`, `<your token>`, `xxxx`, `example`, `...`), a flag, a number or
a value shorter than 6 characters, a file path (`keyfile: /secrets/key.json`), a bare `NAME` in a
Compose list (the host's value is passed through), a value encrypted by sops (`ENC[...]`), and
names about a credential rather than the credential: a word such as `file`, `path`, `url`, `name`,
`user`, `length`, `type`, `enabled` or `header` after the credential word (`PASSWORD_FILE`,
`TOKEN_URL`; before it, as in `DB_USER_PASSWORD`, the name still counts). `auth`, `cookie` and
`bearer` alone do not make a credential name (`AUTH_BACKENDS`, `COOKIE_SAMESITE`). `$$` is read as
a literal `$`, and so is `$` inside single quotes in an env file. `%` is literal too: these formats
have no `%NAME%` reference.

Credentials are named, never quoted: a finding carries the setting's name, the file and the line,
and no value, hash or code snippet, in every report format. Every finding is for review: a
password for a local development database is common and may be fine; one that reaches a shared or
production system is not. Env files are read whether or not they are committed: an `.env` kept out
of version control is still in the audited folder.

## Limits

- Compose `extends`, `include`, profiles and several files combined with `-f` are not merged:
  each file is read on its own.
- Values Compose would take from an `.env` file next to it (`${NAME}` in the Compose file) are not
  followed: the `.env` file is read on its own.
- A password inside a URL (`DATABASE_URL=postgres://user:password@host/db`) or a command-line flag
  (`command: --password=...`) is not read: `*_URL` names are about a location, not a credential.
- `env_file` paths that use a variable, or point outside the audited folder, are not read.
- Names are matched by their words (`DB_PASSWORD`, `dbPassword`); a credential under a name
  without such a word (`DB_PW`, `MASTER`) is not found.
- dbt `profiles.yml` is read as YAML with Jinja left as text; a value built by other Jinja
  (`{{ var('x') }}`) counts as a reference.
