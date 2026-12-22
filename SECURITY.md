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
- From 0.4.0 on, each release image has a signed build provenance and an SBOM (SPDX):
  [how to verify them](docs/ci.md#verify-a-release-image).
- Assayly's own code is scanned by CodeQL, and the repository by OpenSSF Scorecard.

These are measures, not a certification: Assayly has not been audited by a third party.

## Supported versions

Only the latest release receives security fixes while the project is pre-1.0.
