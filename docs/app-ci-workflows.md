# `app.ci-workflows`: GitHub Actions workflow hardening

Reads GitHub Actions workflows (`.github/workflows/*.yml` and `*.yaml`, also in a sub-project, not
under `vendor/` or `third_party/`) as YAML. Nothing is run and no network is used. Each rule follows a GitHub page, listed with the read
date (2026-12-11) in [`data/ci-workflows.yaml`](../src/assayly/packs/app/data/ci-workflows.yaml):
[Secure use reference](https://docs.github.com/en/actions/reference/security/secure-use),
[Workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax),
[Securely using `pull_request_target`](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target),
[Workflow dependency lockfiles](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles)
and the [actions/checkout changelog](https://github.com/actions/checkout/blob/main/CHANGELOG.md).

## Findings

| Rule | Status | Severity | When |
|---|---|---|---|
| `ci-action-unpinned` | confirmed | medium | a step action or a reusable workflow is used by a tag or branch, not a full commit SHA; actions of the `actions` and `github` owners are not reported ("pin actions to a tag only if you trust the creator") |
| `ci-action-unpinned` | review | medium | the same for a step action when an `actions.lock` lockfile sits next to the workflows (it may lock the action; its format is not read) |
| `ci-secret-to-unpinned-action` | confirmed (review with a lockfile) | high | secrets reach such an action through a `${{ }}` expression (`secrets.NAME`, `secrets['NAME']`, `toJSON(secrets)`, any case, not inside a string literal): in its `with`, its `env` or the job's or workflow's `env` (a later `env` overriding a name wins), or a reusable workflow's `secrets` (`inherit` counts as all) |
| `ci-untrusted-checkout` | confirmed | high | a `pull_request_target` workflow checks out the pull request's head (`ref: ${{ github.event.pull_request.head.sha }}`, `refs/pull/${{ github.event.pull_request.number }}/merge`, or `repository:` the fork) with `actions/checkout` below v7, or with `allow-unsafe-pr-checkout: true`; expression case and `['x']` index access are read |
| `ci-untrusted-checkout` | review | high | other references to the pull request's code under `pull_request_target` or `workflow_run` (`github.head_ref`, `workflow_run` head refs), checkout pinned to a SHA or branch (its version cannot be read), `allow-unsafe-pr-checkout` set by an expression, a named pattern under a job or step `if:` that compares `pull_request.head.repo.full_name` or `.fork` (fork pull requests may never reach it), `gh pr checkout`, `git fetch ... pull/` or `git checkout` of the head in `run:` |
| `ci-permissions-write-all` | confirmed | medium | `permissions: write-all` on a job, or at the top when a job inherits it |
| `ci-permissions-default` | review | low | no top-level `permissions` and a job without its own: the token gets the repository or organisation default, read and write to every scope under the permissive setting (the setting is not in the repository) |
| `ci-job-no-timeout` | confirmed | low | jobs that run on a runner without `timeout-minutes`, or with an empty one (GitHub's default is 360 minutes), once per file |
| `ci-workflow-unreadable` | review | low | not YAML, more than one document, not a mapping, over 1 MB, not UTF-8, nested too deeply, or YAML aliases that expand past twice the file's size |

Messages name jobs, actions and secret names, never secret values; long names are shortened. An
unpinned action used several times in one file is reported once, with the number of other lines;
secrets passed to it are reported at each use that passes them. A step or `permissions` value
shared through a YAML alias counts as one line; secrets each job passes to a shared step are
still reported. checkout v7.0.0 and later refuse to
check out fork pull request code on `pull_request_target` and `workflow_run` unless
`allow-unsafe-pr-checkout: true` is set, so a v7 checkout without it is not reported.

No proof tests: the standard library cannot read YAML, so a test could not read the workflow as
the audit does.

## Limits

- Actions of your own organisation cannot be told apart from third-party ones and are reported.
- Docker actions (`docker://image:tag`) are not reported: the pages read say nothing on digests.
- Other triggers that run with the base repository's token, such as `issue_comment` (a comment
  that checks out a pull request), are not read as privileged; the pages read name only
  `pull_request_target` and `workflow_run`.
- A `}}` inside a string literal ends the expression early. A guard is recognised by the head
  repository it compares, whichever way: `!=` (forks only) is also left for review.
- A SHA written in upper case is reported as a tag: GitHub writes SHAs in lower case.
- Only GitHub Actions workflows are read (not composite actions' `action.yml` or Dependabot;
  GitLab CI is read by [`app.gitlab-ci`](app-gitlab-ci.md)). Whether code checked out under `pull_request_target` is then built or run is not
  followed: the checkout alone is reported, as the GitHub page asks.
- Repository and organisation settings (default token permissions, the default
  `pull_request_target` event policy GitHub applies to public repositories, required approvals)
  are not in the repository and are not read.
- Expressions are not evaluated: a `ref:`, `uses:` or `if:` built from a matrix or an input is
  judged from its text, and a guard is recognised only by the head repository it compares.
