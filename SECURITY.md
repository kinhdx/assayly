# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub Security Advisories](https://github.com/kinhdx/assayly/security/advisories/new)
("Report a vulnerability"). Do not open a public issue.

- Acknowledgement within 5 working days, and a first assessment within 10.
- A fix or a mitigation for a confirmed vulnerability is the aim within 90 days, sooner when it is
  severe. The advisory is published with the fixed release and credits the reporter, unless they
  prefer otherwise.

In scope: Assayly's code, its container images and its GitHub Action. For example: a target that
makes Assayly run code, read files outside the target or write outside the output directory; a
secret value stored in an output; data sent off the machine without the opt-in; a target that hides
its findings. The demo project (`demo/`) and the rule fixtures (`tests/semgrep/`) are vulnerable on
purpose and out of scope.

## Handling of audited material

Assayly is designed to process confidential code and configuration:

- Runs locally by default; no telemetry.
- Integrations that send data to third-party services are disabled unless explicitly enabled per run.
- Audit outputs are written only to the output directory you choose.

## How releases are built

- Release images are built by GitHub Actions from the release tag. Actions are pinned to commits and
  base images by digest; Python dependencies and the build backend are installed from lockfiles
  and checked by hash, and downloaded binaries by SHA-256. What a pinned action downloads itself is
  outside these pins.
- gitleaks is compiled from its latest release with current Go and modules, locked in `ci/gitleaks/`,
  because its published binary contains old versions of both. The images have no pip.
- From 0.4.0 on, each release image has a signed build provenance and an SBOM (SPDX):
  [how to verify them](docs/ci.md#verify-a-release-image).
- Assayly's own code is scanned by CodeQL, and the repository by OpenSSF Scorecard.

## Known advisories in the images

Looked up in [OSV](https://osv.dev) on 2026-12-24 for the packages of 0.4.2. To check an image
yourself, scan its [SBOM](docs/ci.md#verify-a-release-image).

- **Debian packages of the base image** (both images): advisories that Debian 13 has published no fix
  for, in glibc, systemd, perl, util-linux and others. None has a fix that the images lack. The base
  image is updated monthly.
- **osv-scanner 2.8.1**, its latest release (`full` image): built with Go 1.27.3; 1.27.4 and 1.27.5 fix
  denial-of-service and proxy handling problems in Go's HTTP, MIME and JSON code. It runs only when
  network access is allowed, and then talks to OSV and deps.dev.
- **`wcmatch` 8.x** (`full` image; fixed in 13.0.0): slow matching of crafted paths. At worst an audit
  takes longer or the Semgrep check stops at its time limit. Semgrep 1.190.0, its latest release,
  requires this version.
- **`mcp`** (`full` image): no open advisory. Semgrep requires 1.29.0, which has some; the image
  installs 1.30.0 instead (`ci/semgrep/overrides.txt`). Assayly only calls `semgrep scan`, which CI
  tests with that version; `semgrep mcp` is not tested.

These are measures, not a certification: Assayly has not been audited by a third party.

## Open OpenSSF Scorecard findings

Scorecard runs on every push to `main` and once a week. These checks are below the top score, and
stay open for the reason given:

| Check | Reason |
|---|---|
| Maintained | The repository is less than 90 days old. |
| Code-Review | There is one maintainer, so no second person approves changes. Changes go through pull requests with CI and automated review, which Scorecard does not count as approval. |
| SAST | CodeQL was added for 0.4.0; the commits before it were not scanned. |
| Vulnerabilities | The outdated packages in `demo/`, which the audit must find, and the `wcmatch` advisories named above. None is a dependency of Assayly itself. |
| Pinned-Dependencies | The two demo Dockerfiles. The base images, actions and dependencies of Assayly are pinned, and a test checks it. |
| Fuzzing | Assayly is not fuzzed. Its tests include malformed and hostile input, which is not the same. |
| CII-Best-Practices | The project has the [passing badge](https://www.bestpractices.dev/projects/18627), a self-assessment. The top score needs the gold badge. |

## Supported versions

Only the latest release receives security fixes while the project is pre-1.0.
