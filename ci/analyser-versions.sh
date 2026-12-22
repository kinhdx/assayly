# Pinned analyser releases, checksum-verified: the one place for the CI `tools` job and the full
# container image (`docker build --target full .`). Plain POSIX shell assignments, read with `.`.
GITLEAKS_VERSION=8.30.1
GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
OSV_SCANNER_VERSION=2.7.1
OSV_SCANNER_SHA256=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
# Semgrep's own dependencies are locked in ci/semgrep/requirements.txt (see docs/ci.md).
SEMGREP_VERSION=1.187.0
