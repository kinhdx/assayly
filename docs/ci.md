# Assayly in CI

Assayly runs in CI as a container: the **full image** holds Assayly with gitleaks, osv-scanner and
Semgrep at the versions pinned in [`ci/analyser-versions.sh`](../ci/analyser-versions.sh), so every
check runs (promptfoo is not included: `ai.promptfoo` needs an authorized endpoint and is set up per
engagement). Each release publishes both images to GitHub Container Registry (linux/amd64):

```bash
docker pull ghcr.io/kinhdx/assayly:0.5.0       # slim: Assayly only, checks that need an analyser are skipped
docker pull ghcr.io/kinhdx/assayly:0.5.0-full  # full: with the analysers
```

`latest` and `full` follow the newest release; pin a version (or a digest) in CI. To build the
images from this repository instead, which takes a few minutes on a hosted runner:

```bash
docker build -t assayly .                     # slim
docker build --target full -t assayly:full .  # full
```

## What fails the job

| Exit code | Meaning |
|---|---|
| 0 | No confirmed finding at or above `--fail-on` (or no `--fail-on`), and no check error |
| 1 | A confirmed finding at or above `--fail-on`, or a check errored, failed to load or was requested but is not installed |
| 2 | Invalid configuration: no audit ran |

Findings that need review and skipped checks never fail the job. The output files are written
before the gate decides, so reports can be uploaded from a failed job. With `--baseline
<findings.json>`, only findings whose fingerprint is not in that earlier run count; see the
README's [CI gating](../README.md#ci-gating) section for how fingerprints behave.

## Network access

Assayly sends nothing to third parties unless the run allows it. `--allow-network` (the action's
`allow-network: "true"`) lets `app.osv` and `app.deps-exist` run: they send the names and versions
of the project's dependencies to the OSV database and to the package registries. Without it those
two checks are skipped and say so in the report.

## GitHub Actions

The repository is a composite action ([`action.yml`](../action.yml)). It runs the released full image
of its own version (or the image given in `image`; empty builds one from its Dockerfile), audits the workspace mounted read-only,
uploads `findings.sarif` to code scanning and the reports as an artifact, then fails with the
audit's exit code.

```yaml
name: Assayly
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      security-events: write # only for the SARIF upload
    steps:
      - uses: actions/checkout@v4
      - uses: kinhdx/assayly@<commit SHA> # pin a commit, as for any third-party action
        with:
          fail-on: high
          baseline: .assayly/baseline.json # optional
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to audit, relative to the workspace |
| `fail-on` | empty | Severity that fails the job (`info` to `critical`); empty: never on findings |
| `baseline` | empty | An earlier `findings.json`, relative to the workspace |
| `config` | empty | Run configuration file, relative to the workspace |
| `allow-network` | `false` | Let `app.osv` and `app.deps-exist` run |
| `image` | the full image of the action's version | Image to run, for example one pinned by digest; empty: build the full image, which takes a few minutes |
| `upload-sarif` | `true` | Upload the SARIF to code scanning |
| `artifact-name` | `assayly-report` | Artifact holding the reports; empty: none |

Outputs: `run-dir` (the folder with `findings.json`, `findings.sarif`, `report.md`, `report.html`),
`sarif` (the copy uploaded to code scanning: its paths start with `path`, so they resolve from the
repository root, and `path` is part of each analysis category, so audits of several folders in one
commit keep their own alerts) and `exit-code`. Each invocation writes to a folder of its own, so a job can
audit several folders.

- **Code scanning** must be enabled for the repository to accept the SARIF upload; on a private
  repository GitHub requires a paid security license for it. Without it, set `upload-sarif: "false"`
  and read the findings from the artifact. Each run's results carry stable fingerprints, so code
  scanning keeps one alert per finding across runs.
- **Baseline**: to adopt the gate on existing code, run once, commit that run's `findings.json`
  (it holds no secret values) as `.assayly/baseline.json`, and pass it as `baseline`. Refresh it
  when you accept the remaining findings.
- **Image**: the default image is named by its version tag, so pinning the action to a commit does
  not pin the image. To pin both, set `image` to the digest you
  [verified](#verify-a-release-image) (`ghcr.io/kinhdx/assayly@sha256:<digest>`).
- **Paths** given to the action must sit inside the workspace: only the workspace is mounted.

This repository's CI runs the action on [`demo/app`](../demo/app) with the full image it builds
(`.github/workflows/ci.yml`, job `docker`), and checks that no check is skipped for a missing
analyser.

## GitLab CI

The same image in two jobs: build it into the project's container registry, then use it as the
audit job's image. This job follows the commands above but is not run by this repository's CI.

```yaml
assayly-image:
  stage: .pre
  image: docker:27
  services: [docker:27-dind]
  script:
    - echo "$CI_REGISTRY_PASSWORD" | docker login -u "$CI_REGISTRY_USER" --password-stdin "$CI_REGISTRY"
    - docker build --target full -t "$CI_REGISTRY_IMAGE/assayly:full" "https://github.com/kinhdx/assayly.git#<commit SHA>"
    - docker push "$CI_REGISTRY_IMAGE/assayly:full"

assayly:
  image:
    name: $CI_REGISTRY_IMAGE/assayly:full
    entrypoint: [""]
  script:
    - assayly run "$CI_PROJECT_DIR" --out "$CI_PROJECT_DIR/assayly-runs" --fail-on high
  artifacts:
    when: always
    paths: [assayly-runs/]
```

The image runs as uid 10001: if the job cannot write to the project directory, give it a user
that can, or write the output elsewhere and copy it into the project directory for the artifact.

## Plain Docker

```bash
mkdir -p runs
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD/my-app:/target:ro" -v "$PWD/runs:/out" \
  ghcr.io/kinhdx/assayly:0.5.0-full run /target --out /out --fail-on high
```

`HOME=/tmp` gives the analysers a writable home when `--user` names a user the image does not
know.

## Verify a release image

From 0.4.0 on, release images carry two signed attestations: the build provenance (which workflow,
tag and commit built it) and an SBOM in SPDX format. Both are signed with the release workflow's
identity (Sigstore, no long-lived key) and checked with the [GitHub CLI](https://cli.github.com/):

```bash
version=0.5.0
image="oci://ghcr.io/kinhdx/assayly:$version-full"
gh attestation verify "$image" --repo kinhdx/assayly \
  --signer-workflow kinhdx/assayly/.github/workflows/release.yml \
  --source-ref "refs/tags/v$version"
gh attestation verify "$image" --repo kinhdx/assayly \
  --signer-workflow kinhdx/assayly/.github/workflows/release.yml \
  --source-ref "refs/tags/v$version" \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --format json --jq '.[0].verificationResult.statement.predicate' > sbom.spdx.json
```

A tag can be moved; to keep the image you verified, use it by digest (`...@sha256:<digest>`).

## Check a published release

`scripts/check_release.py` makes these verifications for both images of a version and adds two
more. It needs Python 3.11 or later and the GitHub CLI, nothing else:

```bash
python scripts/check_release.py 0.5.0            # add --latest for the newest release
```

- The tags are in the registry; with `--latest`, `latest` and `full` name the version's images.
- Provenance and SBOM verify for the image's digest, were signed by the release workflow on the
  version's tag at the commit the tag names today, and are refused when verified against another
  tag.
- No package in either SBOM has an advisory in [OSV](https://osv.dev) that has a fixed version and
  was published more than 45 days ago (`--max-age-days`).

It exits with 1 when a check fails or could not be made. The workflow
[`published-release.yml`](../.github/workflows/published-release.yml) runs it every week on the
latest release, and runs the Action of that release with its default image on the demo project:
no check may end with an error or be skipped for a missing analyser (`ai.promptfoo` is skipped as
always: promptfoo is not in the image). A red run there means the release needs a successor:
usually a dependency of an image has a fix that the image lacks.

What it does not show: OSV is asked by package and version, so software that is not a package in
the SBOM is not covered (the Python interpreter of the base image, which follows the base image
pin). An advisory without a fixed version never fails it; `SECURITY.md` lists those in words.

## Update the pinned analysers

Change the version in `ci/analyser-versions.sh`. gitleaks and osv-scanner are compiled from their
release tags instead of downloaded, because their published binaries can lag behind on Go's security
fixes: also run `go get -tool <package>@v<version>` and `go mod tidy` in `ci/gitleaks/` or
`ci/osv-scanner/` (the `tool` line of its `go.mod` names the package). Newer module versions already in
`go.mod` stay unless the new release needs later ones. For Semgrep, also change
`ci/semgrep/requirements.in` and lock it again with the command at the top of
`ci/semgrep/requirements.txt`; `tests/test_supply_chain.py` checks that they agree. A line in
`ci/semgrep/overrides.txt` replaces a version Semgrep requires with one that has security fixes:
remove it once the new Semgrep release allows that version. The build
backend is locked the same way in `ci/hatchling/`.

## Make a release

For maintainers. The version is `X.Y.Z` below.

1. On a branch, set the version in `pyproject.toml` (then `uv lock`), in the default `image` of
   `action.yml`, and where `README.md` and this page name it. Move the `Unreleased` entries of
   `CHANGELOG.md` under the version and its date.
2. Open the pull request. Its CI `tools` job measures the demo benchmark and uploads it as the
   artifact `demo-benchmark`.
3. Publish that benchmark, twice. The reports in the artifact quote the accuracy that was published
   when they were made, so the first round's reports still quote the previous release:

   ```bash
   python scripts/refresh_benchmark.py <id of the CI run>   # then review the diff, test, commit, push
   python scripts/refresh_benchmark.py <id of the CI run on that push>   # and again
   ```

   The script refuses a benchmark of another version or one below the thresholds of
   `demo/defects.yaml`. It changes `docs/demo/`, `docs/benchmark.md`, the accuracy shown in every
   report (`src/assayly/reporting/data/accuracy.yaml`) and the golden reports.
4. Look the images' packages up again for `SECURITY.md` ("Known advisories in the images"), and
   update its date.
5. Merge, then tag the merge commit `vX.Y.Z` and push the tag. `release.yml` builds both images,
   attests them and moves `latest` and `full` last.
6. `python scripts/check_release.py X.Y.Z --latest` must pass. Then create the GitHub Release for
   the tag as the latest one, with the changelog entries as its notes. The Marketplace page of the
   Action showed 0.4.3 and 0.5.0 by itself after that; look at the page, and only if it still shows the
   previous version, save the release's edit page with "Publish this Action to the GitHub
   Marketplace" ticked (that asks for the owner's second factor).
7. Run `published-release.yml` by hand once: it must be green on the new release.
