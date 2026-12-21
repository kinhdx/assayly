# `app.gitlab-ci`: GitLab CI/CD pipeline hardening

Reads GitLab pipelines (`.gitlab-ci.yml` or `.gitlab-ci.yaml`, also in a sub-project, not under
`vendor/`, `third_party/` or `node_modules/`) and the files they include with `include: local`
(paths and globs from the pipeline's folder, followed through other local files, up to 200 per
pipeline) as YAML. Nothing is run and no network is used. Each rule follows a GitLab page, listed
with the read date (2026-12-20) in [`data/gitlab-ci.yaml`](../src/assayly/packs/app/data/gitlab-ci.yaml):
the [CI/CD YAML syntax reference](https://docs.gitlab.com/ci/yaml/),
[Pipeline security](https://docs.gitlab.com/ci/pipeline_security/),
[CI/CD components](https://docs.gitlab.com/ci/components/) and
[CI/CD variables](https://docs.gitlab.com/ci/variables/).

## Findings

| Rule | Status | Severity | When |
|---|---|---|---|
| `gitlab-include-unpinned` | confirmed | medium | `include: project` without `ref` (GitLab uses the project's `HEAD`; the pipeline security page calls versionless includes unsafe); a component without a version, or by `~latest` or a partial version (`1`, `1.2`) |
| `gitlab-include-unpinned` | review | medium | `include: project` by a `ref` that is not a full commit SHA, or a component by a version that is neither a full release (`1.2.3`) nor a commit SHA: a branch or a tag, which cannot be told apart |
| `gitlab-include-remote-unverified` | confirmed | medium | `include: remote` (or a bare `https://` include) without `integrity` |
| `gitlab-image-not-pinned` | review | low | `image` or `services` (string or `name:`) not pinned by digest (`name@sha256:...`), once per file that writes the image, with each image named. Each job is read as GitLab runs it: its definitions in every file and the templates it `extends` merged key by key, as GitLab merges mappings (a later file and a later parent win; `image: {entrypoint: ...}` keeps the inherited `name`), and `default` unless `inherit: default` turns it off; a `$VARIABLE` is resolved from the job's literal `variables` (its own and its templates'), then the pipeline's it inherits (`inherit: variables`; merged across files, the including file wins), otherwise named as set elsewhere. Templates no job extends, and a `default` image no job takes, are read as written with the pipeline's variables (jobs from includes not read may run them); a template only trigger jobs extend is not reported, as nothing runs it |
| `gitlab-variable-credential` | review | medium | a variable whose name says it holds a credential (`password`, `pass`, `pwd`, `passphrase`, `secret`, `token`, `api_key`, `private_key`, `access_key`, `credential`, `encryption_key`, `signing_key`, ...) is set to a value written in the file, in the pipeline's, a job's or a service's `variables` (also services under `default`, the `variables` of `workflow` and job `rules`, whose conditions are not evaluated, and the `value:` form; with `expand: false` a `$` is part of the value), once per file |
| `gitlab-job-no-timeout` | review | low | jobs without `timeout`, through `extends` or YAML merge keys (a job defined in several files is merged as GitLab merges them: the including file's keys win); once per file (a `default: timeout` is named in the message, not relied on: see Limits) |
| `gitlab-ci-unreadable` | review | low | not YAML, more than one document (other than a `spec:` header), not a mapping, empty, over 1 MB, not UTF-8, nested too deeply, or YAML aliases that expand past twice the file's size |

Not reported: `include: local` and `include: template` (GitLab's own templates), a project
include by a full commit SHA, a component by a full catalog release or a commit SHA (GitLab asks
to "pin their version to a release from the catalog"), a remote include with `integrity`, and
images by digest.

Credentials are named, never quoted: messages carry variable names only. A value that refers to
another variable (`$CI_JOB_TOKEN`; `$$` is a literal dollar sign), is empty, or is a setting
(`true`, `false`, `on`, `off`, `none`) is not reported (numbers are: test passwords often are),
nor are names that describe a credential rather than hold one (`*_URL`, `*_FILE`, `*_PATH`,
`*_USER`, `*_TTL`, `*_EXPIRY`, ...) or set GitLab's secret detection (`SECRET_DETECTION_*`). The rule is for
review because a password for a throwaway test service is common and acceptable.

The timeout rule is for review because the project's timeout (60 minutes unless changed) is a
setting outside the repository. A job that extends a template not in the files read (it may come
from an include), whose `extends` loops, or whose chain is longer than the eleven levels GitLab allows, is not reported; each template is resolved once. Hidden jobs (`.name`) and trigger jobs (also through `extends`) are not jobs here.

Jobs are read as GitLab merges them: `null` drops a key `extends` would bring in (`timeout: null`,
`trigger: null`, `variables: null`, `image: null`), and a local file included more than once takes its
last place in the merge order. `inherit: default` and `inherit: variables` (false, or a list)
decide which `default` images and pipeline variables resolve a job's image.

No proof tests: the standard library cannot read YAML, so a test could not read the pipeline as
the audit does.

## Limits

- Includes from other projects, templates, components and URLs are not fetched: jobs, defaults
  or variables they define are not seen. The timeout message says so when a pipeline has them.
- `default: timeout` does not count as setting a job's timeout: GitLab applies it only where the
  `ci_default_timeout_inheritance` feature flag is on (added in GitLab 19.6, off by default), and
  the flag is not in the repository. The message names it when it is set.
- Variable names ending in `_KEY` count only with a word that makes them a credential
  (`ENCRYPTION_KEY`, `SIGNING_KEY`, ...): `CACHE_KEY` and similar settings are common.
- Merge request pipelines from forks are not judged: whether they run in the parent project with
  its variables is a project setting, not in the repository.
- Branches and tags cannot be told apart from their names, so a project include by a protected
  release tag is still reported for review.
- A pipeline file at another path set in the project settings is not found. `rules:` and
  `workflow:` are not evaluated: a job that never runs is still read.
- Variables are expanded once, from literal values; nested or predefined variables are not, and
  a job variable set with `!reference` is named as set elsewhere.
- An `image` or `inherit` set to `null` in one file and to a mapping in a file merged after it
  is read as null (GitLab keeps the mapping, and the job may then take the rest, such as the
  image's `name`, from `extends`).
