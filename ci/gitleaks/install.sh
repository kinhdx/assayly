#!/bin/sh
# Compiles the pinned gitleaks release to the given path, with the modules locked in go.sum. Same
# build tags and flags as the project's own releases.
set -eu
out=$(realpath "$1")
cd "$(dirname "$0")"
. ../analyser-versions.sh
# Exactly the Go of go.mod, whichever one is installed.
GOTOOLCHAIN="go$(sed -n 's/^go //p' go.mod)"
export GOTOOLCHAIN
CGO_ENABLED=0 go build -mod=readonly -trimpath -tags gore2regex \
  -ldflags "-s -w -X=github.com/zricethezav/gitleaks/v8/version.Version=${GITLEAKS_VERSION}" \
  -o "$out" github.com/zricethezav/gitleaks/v8
test "$("$out" version)" = "${GITLEAKS_VERSION}"
