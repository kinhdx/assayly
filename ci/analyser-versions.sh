# Pinned analyser releases: the one place for the CI `tools` job and the full container image
# (`docker build --target full .`). Plain POSIX shell assignments, read with `.`.
# gitleaks and osv-scanner are compiled from source, locked in their folder's go.mod and go.sum
# (see docs/ci.md).
GITLEAKS_VERSION=8.30.1
OSV_SCANNER_VERSION=2.8.1
# Semgrep's own dependencies are locked in ci/semgrep/requirements.txt (see docs/ci.md).
SEMGREP_VERSION=1.190.0
# Writes the SBOMs of the release images (release.yml); not part of any image.
SYFT_VERSION=1.57.2
SYFT_SHA256=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
