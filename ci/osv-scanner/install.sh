#!/bin/sh
# Compiles the pinned osv-scanner release to the given path, with the modules locked in go.sum.
set -eu
out=$(realpath "$1")
cd "$(dirname "$0")"
. ../analyser-versions.sh
# Exactly the Go of go.mod, whichever one is installed.
GOTOOLCHAIN="go$(sed -n 's/^go //p' go.mod)"
export GOTOOLCHAIN
CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "-s -w" \
  -o "$out" github.com/google/osv-scanner/v2/cmd/osv-scanner
"$out" --version | grep -qx "osv-scanner version: ${OSV_SCANNER_VERSION}"
